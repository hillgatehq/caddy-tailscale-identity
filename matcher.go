package tailscaleidentity

import (
	"errors"
	"net/http"
	"slices"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Matcher is the tailscale request matcher; README.md describes what it matches.
type Matcher struct {
	// The tags of which a tagged node must have at least one to match.
	Tags []string `json:"tags,omitempty"`
	// The login names of the users whose untagged nodes match.
	Users []string `json:"users,omitempty"`
}

var (
	_ caddy.Validator                   = (*Matcher)(nil)
	_ caddyfile.Unmarshaler             = (*Matcher)(nil)
	_ caddyhttp.RequestMatcherWithError = (*Matcher)(nil)
)

func (*Matcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.matchers.tailscale",
		New: func() caddy.Module { return new(Matcher) },
	}
}

// UnmarshalCaddyfile reads `tailscale user <login names...>` and `tailscale tag <tags...>`,
// merging every such line of one matcher set.
func (m *Matcher) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if !d.NextArg() {
			return d.ArgErr()
		}
		field := d.Val()
		values := d.RemainingArgs()
		if len(values) == 0 {
			return d.ArgErr()
		}
		switch field {
		case "tag":
			m.Tags = append(m.Tags, values...)
		case "user":
			m.Users = append(m.Users, values...)
		default:
			return d.Errf("the tailscale matcher has no field %q, only user and tag", field)
		}
	}
	return nil
}

func (m *Matcher) Validate() error {
	if len(m.Users) == 0 && len(m.Tags) == 0 {
		return errors.New("the tailscale matcher lists no users and no tags")
	}
	return nil
}

func (m *Matcher) MatchWithError(r *http.Request) (bool, error) {
	// Refusing, rather than not matching, keeps `not tailscale ...` from admitting everyone.
	node, ok := r.Context().Value(nodeContextKey{}).(*node)
	if !ok {
		return false, errors.New("the tailscale matcher ran on a request the tailscale_identity handler has not identified")
	}
	if len(node.tags) > 0 {
		return slices.ContainsFunc(node.tags, func(tag string) bool { return slices.Contains(m.Tags, tag) }), nil
	}
	return slices.Contains(m.Users, node.user), nil
}
