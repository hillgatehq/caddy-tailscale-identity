# caddy-tailscale-identity

Identify requests to Caddy by the Tailscale node that opened the connection. The `tailscale_identity` handler asks the
local `tailscaled` daemon for the caller's identity and passes it to upstreams in request headers. The `tailscale`
matcher lets Caddy restrict access by user or [tag](https://tailscale.com/kb/1068/tags).

## Build with xcaddy

If you run Caddy in Docker, skip to [Build with Docker](#build-with-docker).

Use Go 1.26 or later and [xcaddy](https://github.com/caddyserver/xcaddy) to build Caddy with both modules:

```bash
xcaddy build v2.11.9 --with github.com/hillgatehq/caddy-tailscale-identity
./caddy list-modules --skip-standard
```

Look for `http.handlers.tailscale_identity` and `http.matchers.tailscale` in the output. To build from a local checkout,
run this command in the module directory:

```bash
xcaddy build v2.11.9 --with github.com/hillgatehq/caddy-tailscale-identity="$PWD"
```

## Build with Docker

Save this as `Dockerfile`. The official Caddy builder includes Go and xcaddy. Only the resulting Caddy binary is copied
into the runtime image.

```dockerfile
FROM caddy:2.11.9-builder-alpine AS builder
RUN xcaddy build --with github.com/hillgatehq/caddy-tailscale-identity

FROM caddy:2.11.9-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
```

To include other Caddy plugins, add one `--with` flag per plugin to the `xcaddy build` command. For repeatable builds,
pin each plugin by appending `@` and a release tag or commit hash to its module path.

Build the image from the directory containing the Dockerfile and check that `http.handlers.tailscale_identity` and
`http.matchers.tailscale` are listed:

```bash
docker build --tag caddy-identity .
docker run --rm caddy-identity caddy list-modules --skip-standard
```

## Try it on your tailnet

Run Caddy on a Linux host connected to your tailnet. The Caddy process needs permission to query the local Tailscale
WhoIs API through `/run/tailscale/tailscaled.sock`. In a container, mount the host's socket directory at
`/run/tailscale` and preserve the source address of incoming connections.

Save this as `Caddyfile`. It listens on the host's Tailscale IPv4 address and returns the calling node's name:

```caddyfile
http://:8080 {
	bind {$TAILSCALE_IP}
	tailscale_identity
	respond "Hello, {http.request.header.Tailscale-Node}"
}
```

To run the binary directly:

```bash
TAILSCALE_IP="$(tailscale ip -4)" ./caddy run --config Caddyfile
```

To run the Docker image on Linux, use the host network so Caddy sees each caller's Tailscale address. Mount the socket
directory so Caddy can query the host's `tailscaled`. Only give trusted containers access to this socket: a read-only
mount still permits API calls.

```bash
docker run --rm --network host \
  --env TAILSCALE_IP="$(tailscale ip -4)" \
  --volume /run/tailscale:/run/tailscale:ro \
  --volume "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy-identity
```

From another node allowed to reach TCP port 8080, open `http://100.64.0.2:8080/`, replacing `100.64.0.2` with the
server's Tailscale IP. A node named `laptop` should see `Hello, laptop`. An unknown address gets HTTP 403. If the lookup
fails or returns an invalid identity, Caddy returns HTTP 500. In both cases the request stops there.

## Restrict access to an upstream

Replace the site above with this one to proxy requests from Alice's untagged devices or any device with `tag:build`. Use
your own login names, tags and upstream address.

```caddyfile
http://:8080 {
	bind {$TAILSCALE_IP}
	tailscale_identity {
		app_capability example.com/cap/projects
	}
	@denied not {
		tailscale user alice@example.com
		tailscale tag tag:build
	}
	respond @denied 403
	reverse_proxy 127.0.0.1:9000
}
```

Each `user` or `tag` line accepts multiple space-separated values. All lines in a matcher set merge. An untagged node
matches an exact login name; a tagged node matches if any of its tags matches exactly.

The matcher reads the identity saved by `tailscale_identity` in the request context. Later header changes cannot change
the match. Caddy orders `tailscale_identity` before `request_header`, `respond` and `reverse_proxy`. If the matcher runs
before the handler, for example on `redir`, the request fails with HTTP 500 even under `not`.

## Request headers

The handler first removes client-supplied copies of these four headers, including spellings with underscores. It then
sets the applicable headers for subsequent handlers:

- `Tailscale-Node`: the first label of the MagicDNS name, such as `laptop`.
- `Tailscale-User-Login`: the user's login name, such as `alice@example.com`, on untagged nodes only.
- `Tailscale-Tags`: comma-separated tags, such as `tag:build,tag:test`, on tagged nodes only.
- `Tailscale-App-Capabilities`: selected application grants, omitted by default.

Caddy's access log records the original client headers. Use `tailscale_node` and either `tailscale_user_login` or
`tailscale_tags` for the identity returned by `tailscaled`.

### Application capabilities

Add one `app_capability` line per capability the application uses. For both user-owned and tagged nodes, the handler
selects exact names from `CapMap` in the same WhoIs response. It forwards all values for each match in one
`Tailscale-App-Capabilities` header. For example, the configuration above could send:

```json
{ "example.com/cap/projects": [{ "name": "one" }, { "name": "two" }] }
```

If no configured name is present, the handler omits the header. A matching name with an empty array is preserved. As in
[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve#app-capabilities-header), non-ASCII JSON uses RFC
2047 Q encoding. Decode it before parsing the JSON. The upstream must check the
[grants](https://tailscale.com/kb/1537/grants-app-capabilities) required for each operation. Forwarding a capability
does not require callers to have it.

## Trust boundaries

- Accept connections directly over Tailscale. The handler looks up the connection's remote IP and port and ignores
  `X-Forwarded-For`. An intervening proxy can cause every request to carry the proxy's identity.
- Allow only this Caddy instance to reach the upstream, or have the upstream authenticate Caddy, for example with mutual
  TLS. Anyone who can bypass Caddy can supply forged headers. A loopback listener still allows local callers.
- Authorize by user, tag or application grant. A machine name can pass to another node after a rename or deletion.

## Testing

Run `go test ./...` from the repository root, or use Docker:

```bash
docker run --rm --volume "$PWD:/src:ro" --workdir /src \
  caddy:2.11.9-builder-alpine go test ./...
```

The tests use a fake WhoIs API on a temporary Unix socket. They cover forged headers, lookup failures, capability
selection and encoding, user and tag matching, and Caddyfile directive order. No live tailnet is required.

## License

[Apache License 2.0](LICENSE)
