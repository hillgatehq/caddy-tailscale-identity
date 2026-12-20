package tailscaleidentity

import (
	"errors"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Example whois responses for an untagged node and a tagged node.
const userNodeWhoIs = `{
	"Node": {"Name": "laptop.example.ts.net."},
	"UserProfile": {"LoginName": "alice@example.com"},
	"CapMap": null
}`

const taggedNodeWhoIs = `{
	"Node": {"Name": "builder.example.ts.net.", "Tags": ["tag:build"]},
	"UserProfile": {"LoginName": "builder.example.ts.net"},
	"CapMap": null
}`

// newHandler returns a handler whose tailscaled, on a socket of its own, answers whois for
// each address in whoIsByAddress with its JSON, and for any other with 404, as tailscaled does.
func newHandler(t *testing.T, whoIsByAddress map[string]string) *Handler {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "tailscaled.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	whoIsURL, err := url.Parse(localAPIURL + "/whois")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != whoIsURL.Host || r.URL.Path != whoIsURL.Path {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		whoIs, ok := whoIsByAddress[r.URL.Query().Get("addr")]
		if !ok {
			http.Error(w, "no match for IP:port", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(whoIs))
	}))
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	handler := &Handler{localAPI: newLocalAPIClient(socketPath)}
	t.Cleanup(func() { handler.Cleanup() })
	return handler
}

// serve sends a request from address with the forged identity headers, and returns the
// headers the next handler saw, or nil when it was not called.
func serve(t *testing.T, handler *Handler, address string) (http.Header, error) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	request.RemoteAddr = address
	request.Header.Set(userLoginHeader, "forged@example.com")
	request.Header.Set(nodeHeader, "forged")
	request.Header.Set(tagsHeader, "tag:forged")
	request.Header.Set("Tailscale-App-Capabilities", `{"example.com/cap/projects":[{"name":"forged"}]}`)
	request.Header.Set("Tailscale_App_Capabilities", "forged")
	var headers http.Header
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		headers = r.Header
		return nil
	})
	err := handler.ServeHTTP(httptest.NewRecorder(), request, next)
	return headers, err
}

func TestNodes(t *testing.T) {
	for _, test := range []struct {
		name    string
		whoIs   string
		headers map[string]string
	}{
		{
			name:    "user",
			whoIs:   userNodeWhoIs,
			headers: map[string]string{nodeHeader: "laptop", userLoginHeader: "alice@example.com"},
		},
		{
			name:    "tagged",
			whoIs:   taggedNodeWhoIs,
			headers: map[string]string{nodeHeader: "builder", tagsHeader: "tag:build"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const address = "100.64.0.1:51234"
			handler := newHandler(t, map[string]string{address: test.whoIs})
			headers, err := serve(t, handler, address)
			if err != nil {
				t.Fatal(err)
			}
			for _, header := range []string{nodeHeader, userLoginHeader, tagsHeader} {
				if got, want := headers.Get(header), test.headers[header]; got != want {
					t.Errorf("%s %q, want %q", header, got, want)
				}
			}
		})
	}
}

func TestUnknownAddress(t *testing.T) {
	handler := newHandler(t, map[string]string{})
	headers, err := serve(t, handler, "192.0.2.1:51234")
	var handlerError caddyhttp.HandlerError
	if !errors.As(err, &handlerError) || handlerError.StatusCode != http.StatusForbidden {
		t.Fatalf("error %v", err)
	}
	if headers != nil {
		t.Error("next handler called")
	}
}

func TestUnreachableTailscaled(t *testing.T) {
	handler := &Handler{localAPI: newLocalAPIClient(filepath.Join(t.TempDir(), "tailscaled.sock"))}
	headers, err := serve(t, handler, "100.64.0.1:51234")
	if err == nil {
		t.Fatal("no error")
	}
	if headers != nil {
		t.Error("next handler called")
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	if err := new(Handler).UnmarshalCaddyfile(caddyfile.NewTestDispenser("tailscale_identity")); err != nil {
		t.Error(err)
	}
	for _, input := range []string{
		"tailscale_identity on",
		"tailscale_identity {\n\tsocket /tmp/x\n}",
		"tailscale_identity {\n\tapp_capability\n}",
		"tailscale_identity {\n\tapp_capability \"\"\n}",
		"tailscale_identity {\n\tapp_capability one two\n}",
	} {
		if err := new(Handler).UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestAppCapabilities(t *testing.T) {
	const address = "100.64.0.1:51234"
	const grants = `{"example.com/cap/projects":[{"name":"one"},{"name":"two"}],"example.com/cap/reports":[]}`
	const reports = `{"example.com/cap/reports":[{"name":"Montréal"}]}`
	const capabilities = `{
		"example.com/cap/projects": [{"name":"one"}, {"name":"two"}],
		"example.com/cap/projects-extra": [{"name":"other"}],
		"example.com/cap/reports": []
	}`
	const configured = `tailscale_identity {
		app_capability example.com/cap/projects
		app_capability example.com/cap/reports
	}`
	for _, test := range []struct {
		name, input, whoIs, capabilities, want string
	}{
		{"default", "tailscale_identity", taggedNodeWhoIs, capabilities, ""},
		{"no grants", configured, userNodeWhoIs, "null", ""},
		{"unrelated grant", configured, taggedNodeWhoIs, `{"example.com/cap/other":[]}`, ""},
		{"tagged", configured, taggedNodeWhoIs, capabilities, grants},
		{"user", configured, userNodeWhoIs, reports, mime.QEncoding.Encode("utf-8", reports)},
	} {
		t.Run(test.name, func(t *testing.T) {
			whoIs := strings.Replace(test.whoIs, `"CapMap": null`, `"CapMap": `+test.capabilities, 1)
			handler := newHandler(t, map[string]string{address: whoIs})
			if err := handler.UnmarshalCaddyfile(caddyfile.NewTestDispenser(test.input)); err != nil {
				t.Fatal(err)
			}
			headers, err := serve(t, handler, address)
			if err != nil {
				t.Fatal(err)
			}
			if got := headers.Get("Tailscale-App-Capabilities"); got != test.want {
				t.Errorf("capabilities %q, want %q", got, test.want)
			}
			if headers.Get("Tailscale_App_Capabilities") != "" {
				t.Error("forwarded a forged capability header")
			}
		})
	}
}
