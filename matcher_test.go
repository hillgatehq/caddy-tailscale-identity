package tailscaleidentity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// match runs matcher on a request the handler identified as the node whoIs describes.
func match(t *testing.T, matcher *Matcher, whoIs string) bool {
	t.Helper()
	const address = "100.64.0.1:51234"
	handler := newHandler(t, map[string]string{address: whoIs})
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	request.RemoteAddr = address
	var matched bool
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		var err error
		matched, err = matcher.MatchWithError(r)
		return err
	})
	if err := handler.ServeHTTP(httptest.NewRecorder(), request, next); err != nil {
		t.Fatal(err)
	}
	return matched
}

func TestMatch(t *testing.T) {
	for _, test := range []struct {
		name    string
		matcher Matcher
		whoIs   string
		matched bool
	}{
		{
			name:    "listed user",
			matcher: Matcher{Users: []string{"bob@example.com", "alice@example.com"}},
			whoIs:   userNodeWhoIs,
			matched: true,
		},
		{
			name:    "unlisted user",
			matcher: Matcher{Users: []string{"bob@example.com"}, Tags: []string{"tag:build"}},
			whoIs:   userNodeWhoIs,
			matched: false,
		},
		{
			name:    "listed tag",
			matcher: Matcher{Users: []string{"alice@example.com"}, Tags: []string{"tag:build"}},
			whoIs:   taggedNodeWhoIs,
			matched: true,
		},
		{
			name:    "tag prefix",
			matcher: Matcher{Tags: []string{"tag:buil"}},
			whoIs:   taggedNodeWhoIs,
			matched: false,
		},
		{
			// tailscaled answers a tagged node's MagicDNS name as its login name.
			name:    "tagged node's login name",
			matcher: Matcher{Users: []string{"builder.example.ts.net"}},
			whoIs:   taggedNodeWhoIs,
			matched: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := match(t, &test.matcher, test.whoIs); got != test.matched {
				t.Errorf("matched %v, want %v", got, test.matched)
			}
		})
	}
}

func TestMatchUnidentified(t *testing.T) {
	matcher := Matcher{Users: []string{"alice@example.com"}}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	if _, err := matcher.MatchWithError(request); err == nil {
		t.Error("no error")
	}
	notMatcher := caddyhttp.MatchNot{MatcherSets: []caddyhttp.MatcherSet{{&matcher}}}
	if _, err := notMatcher.MatchWithError(request); err == nil {
		t.Error("no error under not")
	}
}

func TestMatcherUnmarshalCaddyfile(t *testing.T) {
	var matcher Matcher
	input := "tailscale user alice@example.com bob@example.com\ntailscale tag tag:build"
	if err := matcher.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(matcher.Users, " "), "alice@example.com bob@example.com"; got != want {
		t.Errorf("users %q, want %q", got, want)
	}
	if got, want := strings.Join(matcher.Tags, " "), "tag:build"; got != want {
		t.Errorf("tags %q, want %q", got, want)
	}
	for _, input := range []string{"tailscale", "tailscale user", "tailscale node builder"} {
		if err := new(Matcher).UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if err := new(Matcher).Validate(); err == nil {
		t.Error("validated a matcher with no users and no tags")
	}
}

// A site restricted with the matcher, as README.md shows, adapts to one tailscale matcher
// listing both lines' entries, checked after tailscale_identity.
func TestCaddyfileAdapts(t *testing.T) {
	const input = `https://app.example.com {
	tailscale_identity {
		app_capability example.com/cap/projects
	}
	@denied not {
		tailscale user alice@example.com
		tailscale tag tag:build
	}
	respond @denied 403
	respond "Welcome"
}`
	output, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Routes []struct {
								Match  []map[string]json.RawMessage
								Handle []struct {
									Handler         string
									AppCapabilities []string `json:"app_capabilities"`
								}
							}
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(output, &config); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, server := range config.Apps.HTTP.Servers {
		for _, route := range server.Routes {
			for _, handle := range route.Handle {
				for _, subroute := range handle.Routes {
					for _, matcherSet := range subroute.Match {
						got = append(got, string(matcherSet["not"]))
					}
					got = append(got, subroute.Handle[0].Handler)
					got = append(got, subroute.Handle[0].AppCapabilities...)
				}
			}
		}
	}
	want := []string{
		"tailscale_identity", "example.com/cap/projects",
		`[{"tailscale":{"tags":["tag:build"],"users":["alice@example.com"]}}]`,
		"static_response", "static_response",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("routes %q, want %q", got, want)
	}
}
