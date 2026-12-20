// Package tailscaleidentity holds the http.handlers.tailscale_identity module, which asks the
// host's tailscaled which tailnet node sent each request and tells the handlers after it in
// request headers, and the http.matchers.tailscale module, which matches on that node.
package tailscaleidentity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

const (
	appCapabilitiesHeader = "Tailscale-App-Capabilities"
	nodeHeader            = "Tailscale-Node"
	tagsHeader            = "Tailscale-Tags"
	userLoginHeader       = "Tailscale-User-Login"
)

const socketPath = "/run/tailscale/tailscaled.sock"

// The local tailscaled's API answers on its socket under this host name alone.
const localAPIURL = "http://local-tailscaled.sock/localapi/v0"

// The handler stores the request's *node under this key for the matcher.
type nodeContextKey struct{}

func init() {
	caddy.RegisterModule(new(Handler))
	caddy.RegisterModule(new(Matcher))
	httpcaddyfile.RegisterHandlerDirective("tailscale_identity", parseCaddyfile)
	// After the authentication handlers, and before any handler that changes request headers,
	// answers or proxies.
	httpcaddyfile.RegisterDirectiveOrder("tailscale_identity", httpcaddyfile.Before, "request_header")
}

// Handler is the tailscale_identity handler; README.md describes what it sets and refuses.
type Handler struct {
	// The names of the application capabilities this site forwards.
	AppCapabilities []string `json:"app_capabilities,omitempty"`

	localAPI *http.Client
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)

func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.tailscale_identity",
		New: func() caddy.Module { return new(Handler) },
	}
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	handler := new(Handler)
	return handler, handler.UnmarshalCaddyfile(h.Dispenser)
}

// UnmarshalCaddyfile reads tailscale_identity with an optional block of app_capability lines.
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		if d.Val() != "app_capability" {
			return d.Errf("unknown tailscale_identity option %q", d.Val())
		}
		var name string
		if !d.AllArgs(&name) || name == "" {
			return d.ArgErr()
		}
		h.AppCapabilities = append(h.AppCapabilities, name)
	}
	return nil
}

func (h *Handler) Provision(caddy.Context) error {
	h.localAPI = newLocalAPIClient(socketPath)
	return nil
}

func (h *Handler) Cleanup() error {
	h.localAPI.CloseIdleConnections()
	return nil
}

func newLocalAPIClient(socketPath string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socketPath)
		},
	}}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Some upstreams treat underscores and hyphens in header names alike.
	for name := range r.Header {
		switch http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-")) {
		case appCapabilitiesHeader, nodeHeader, tagsHeader, userLoginHeader:
			delete(r.Header, name)
		}
	}
	node, err := h.getNode(r.Context(), r.RemoteAddr)
	if err != nil {
		return err
	}
	if node == nil {
		return caddyhttp.Error(http.StatusForbidden, fmt.Errorf("no tailnet node has the address %s", r.RemoteAddr))
	}
	r.Header.Set(nodeHeader, node.name)
	if len(node.appCapabilities) > 0 {
		data, err := json.Marshal(node.appCapabilities)
		if err != nil {
			return err
		}
		r.Header.Set(appCapabilitiesHeader, mime.QEncoding.Encode("utf-8", string(data)))
	}
	logFields := []zap.Field{zap.String("tailscale_node", node.name)}
	if len(node.tags) > 0 {
		r.Header.Set(tagsHeader, strings.Join(node.tags, ","))
		logFields = append(logFields, zap.Strings("tailscale_tags", node.tags))
	} else {
		r.Header.Set(userLoginHeader, node.user)
		logFields = append(logFields, zap.String("tailscale_user_login", node.user))
	}
	// The access log records the request headers as the client sent them.
	if extraLogFields, ok := r.Context().Value(caddyhttp.ExtraLogFieldsCtxKey).(*caddyhttp.ExtraLogFields); ok {
		for _, logField := range logFields {
			extraLogFields.Add(logField)
		}
	}
	return next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), nodeContextKey{}, node)))
}

type node struct {
	appCapabilities map[string][]json.RawMessage
	name            string
	tags            []string
	// The login name of the node's user; empty on a tagged node.
	user string
}

// getNode returns the tailnet node at address (ip:port), or nil when none has it.
func (h *Handler) getNode(ctx context.Context, address string) (*node, error) {
	whoIsURL := localAPIURL + "/whois?" + url.Values{"addr": {address}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, whoIsURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := h.localAPI.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Reading to the end lets the transport reuse the connection.
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}()
	if response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return nil, fmt.Errorf("tailscale whois answered %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var whoIs struct {
		CapMap map[string][]json.RawMessage
		Node   struct {
			// The full MagicDNS name, with a trailing dot: <name>.<tailnet>.ts.net.
			Name string
			// Absent on an untagged node.
			Tags []string
		}
		UserProfile struct {
			// On a tagged node, the node's MagicDNS name rather than a user's.
			LoginName string
		}
	}
	if err := json.NewDecoder(response.Body).Decode(&whoIs); err != nil {
		return nil, fmt.Errorf("tailscale whois answered unreadable JSON: %w", err)
	}
	name, _, _ := strings.Cut(whoIs.Node.Name, ".")
	if name == "" {
		return nil, fmt.Errorf("tailscale whois answered no node name for %s", address)
	}
	caller := &node{name: name, tags: whoIs.Node.Tags}
	if len(caller.tags) == 0 {
		if whoIs.UserProfile.LoginName == "" {
			return nil, fmt.Errorf("tailscale whois answered no login name for the untagged node %s", name)
		}
		caller.user = whoIs.UserProfile.LoginName
	}
	for _, capability := range h.AppCapabilities {
		values, ok := whoIs.CapMap[capability]
		if !ok {
			continue
		}
		if caller.appCapabilities == nil {
			caller.appCapabilities = make(map[string][]json.RawMessage)
		}
		caller.appCapabilities[capability] = values
	}
	return caller, nil
}
