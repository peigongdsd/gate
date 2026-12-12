# Operating Gate

Start with the [complete NixOS example](../README.md#quick-start). The snippets below extend an existing HTTPS host.

## Access logs

Gate logs the configured listener, host, route and HTTP status for each request.
On busy sites, set `services.gate.accessLog = false;` to compile out these
records. This leaves service diagnostics, warnings and errors available.
Use `RUST_LOG` for runtime filtering when access logging is compiled in.

## Rewrites, redirects and query strings

Gate matches the normalized path. It keeps the request query separate and
appends it once after prefix stripping, rewriting or redirecting. Repeated
keys, empty values, order and percent encoding are preserved.

```nix
services.gate.virtualHosts."app.example.net".patterns = [
  {
    regex = "^/old/([a-z]+)$";
    redirect.target = "https://docs.example.net/guide/$1";
  }
  {
    regex = "^/v1/([a-z]+)$";
    proxyTo = "dashboard";
    rewritePath = "/api/$1";
  }
];
```

For example, `/v1/items?tag=a&tag=b` reaches the upstream as
`/api/items?tag=a&tag=b`. A redirect to another origin also carries
the original query. Choose a destination trusted to receive those values.

When upgrading, remove any literal query or fragment from `rewritePath`
and `redirect.target`. Gate rejects such declarations during Nix evaluation.
If an application needs to add or replace query parameters, handle that in
the application. A redirect can use a fixed HTTP(S) origin followed by
`{path}`, which already includes the leading slash. Placeholders and regex
captures apply only to the path. An invalid expanded path returns HTTP 400.

## Device bindings

Gate binds sockets to existing Linux interfaces. Configure the network
services separately. Use `services.gate.transports` to give a binding a name
and reference it from one or more listeners. Each listener still controls
its own port, protocol, HTTP/3 and `openFirewall`.

```nix
services.gate.transports = {
  home.type = "tailscale";
  mesh.type = "yggdrasil";
  research = {
    type = "nebula";
    network = "lab";
    addresses = [ "0.0.0.0" "::" ];
  };
  private = {
    type = "device";
    interfaces = [ "wg0" ];
    addresses = [ "0.0.0.0" ];
    requiredForReadiness = true;
  };
};
```

| Transport type | Interface source | Addresses |
| --- | --- | --- |
| `device` (default) | Set `interfaces` to one or more distinct Linux device names. | Set `addresses` to one or more IPv4 or IPv6 addresses. |
| `tailscale` | Enable `services.tailscale` with a kernel `interfaceName`. Gate rejects userspace mode and `--tun` overrides. | IPv4 and IPv6. |
| `nebula` | Selects the enabled `services.nebula.networks` entry with the same name as the transport. Set `network` to select a different entry. Its TUN must be enabled. | Defaults to `[ "0.0.0.0" ]`. Set `addresses` on the transport to include IPv6. |
| `yggdrasil` | Enable `services.yggdrasil` with a fixed `settings.IfName`, such as `"ygg0"`. Gate rejects missing, empty, null, `auto` and `none` values. | IPv6 only. |

For direct IP listeners, leave `transport` at its default of `"ip"` and set
`addresses` on the listener. Its optional `interfaces` list restricts the
binding to specific devices. An empty list accepts all interfaces.
The shortcuts `transport = "tailscale";` and `transport = "yggdrasil";`
use the same bindings as their named equivalents. Gate reserves the names
`ip`, `tailscale`, `yggdrasil` and `nebula`.

**Upgrading Nebula listeners from 0.3.0.** For a listener with
`nebula.network = "lab";`, remove that option, declare
`services.gate.transports.lab.type = "nebula";` and change the listener to
`transport = "lab";`. Move any explicit addresses and readiness setting to
the transport. To give the transport a different name, use an explicit
`network` as in `research` above. NixOS normally names the interface
`nebula.lab`. Gate honors `settings.tun.dev` and `settings.tun.disabled`
over `tun.device` and `tun.disable`.

Multiple transports may refer to the same device. Gate checks the resulting
listeners for overlapping sockets during Nix evaluation. An unrestricted
wildcard already covers every device in that address family. With
`openFirewall = true`, a scoped listener opens TCP and any HTTP/3 UDP port
only on its devices in the NixOS firewall. Nebula's own firewall still applies.
A local process can still reach a locally assigned address. Use application
authentication where you need an identity.

Unscoped listeners must bind at startup. For device-bound listeners the default
is `requiredForReadiness = false`. Gate attempts each binding once before
signalling readiness. A missing device shows as `waiting`, a bind failure as
`retrying` and a successful bind as `active` in `gate status`. Gate retries
every second and never broadens the binding. To wait for every address and
device, set `requiredForReadiness = true` on the named transport or on the
direct or preset listener. Gate exits on startup timeout after 25 seconds
and systemd retries. The setting affects the initial readiness notification
only. Healthy listeners keep serving if a device later disappears.

## HTTP/3 behavior

Set `http3 = true` on an HTTPS listener. Clients need UDP on the same port
as TCP. Gate advertises HTTP/3 only for the receiving listener. A connection
uses the same certificate cache, hostname and access rules as TCP. Reloading
certificates affects subsequent handshakes.

Requests and responses stream with backpressure. Cancelling a response ends
its upstream exchange while other streams on the connection continue. An
incomplete upstream response resets that stream. Gate consumes request
trailers without forwarding them. The adapter can send response trailers
provided by Pingora, but the pinned HTTP/1.1 upstream implementation discards
chunked trailers. Applications that depend on trailers should account for
this limitation. Use HTTP/1.1 for WebSocket upgrades.

Gate sends QUIC keepalives during quiet periods. The connection closes after
30 seconds with no active requests. A quiet long poll can continue past that
interval, subject to the upstream timeout and the peer's own limits. Gate
allows 30 seconds for request headers and applies 60-second timeouts to
downstream body reads, response writes and request draining.

Repeated stream resets can accumulate bookkeeping in the HTTP/3 libraries.
After 64 resets, Gate sends GOAWAY so the client can reconnect. Active requests
have up to 60 seconds to drain. Successful requests do not consume this budget.

## Tailscale listeners and certificates

The [Tailscale example](../README.md#public-and-tailscale-sites-on-one-port) shares one port across
two interfaces. Leave `addresses` and `interfaces` unset on the Tailscale
listener. An ordinary listener with overlapping addresses on that port
must declare its own disjoint `interfaces`. With `openFirewall = true`, Gate
opens TCP and optional HTTP/3 UDP only on the selected interfaces. Check
any separate firewall rules you already have for those ports.

Use `gate describe` to inspect the compiled scope. Run `gate status` as
root or the Gate service user to see which devices and certificates are
ready. A tunnel can exist before Tailscale signs in. An active listener
therefore only confirms that Gate has bound its sockets.

For `tls.tailscale`, Gate sets `services.tailscale.permitCertUid` to
`"gate"`. Each hostname gets its own systemd service and daily timer.
The service runs `tailscale cert` at boot and on timer events, retries
failed fetches after one minute and asks Gate to reload successful
exports from `/var/lib/gate-tailscale/<hostname>/`. To inspect a fetch,
run `journalctl -u gate-tailscale-certs@web.example-tailnet.ts.net.service`
with your own hostname. The local daemon determines which names it can
issue. Each must be a full `.ts.net` hostname without aliases.

## Browser access

```nix
{
  services.gate.oidc.providers.company = {
    issuer = "https://id.example.net/realms/company";
    clientId = "app"; clientSecretFile = "/run/secrets/gate-oidc";
    scopes = ["openid" "groups"]; groupsClaim = "groups";
  };
  services.gate.accessPolicies.staff = {
    provider = "company"; requireAnyGroup = ["operators"]; passIdentity = true;
  };
  services.gate.virtualHosts."app.example.net".access = "staff";
}
```

Concurrent logins share discovery for each provider. A failed discovery is
cached for three seconds before Gate tries again. The ten-second discovery
deadline includes time spent waiting for another login to refresh the keys.

Register the exact callback `https://app.example.net/_gate/oidc/callback`. Native login uses authorization code with S256 PKCE, state, nonce, ID tokens verified with the configured signing algorithm and opaque host-only cookies. Gate keeps sessions in `/var/lib/gate/sessions.redb` across process restarts. The first switch from a SQLite-based generation starts a fresh session store, so each protected host signs in through the existing provider again. Previous generations still use their original SQLite file on rollback. Gate forwards the verified issuer and subject as `X-Gate-Issuer` and `X-Gate-Subject` when enabled. Protect backend listeners from direct untrusted access. An API route can set `unauthenticated = "status401"`. Logout uses a confirmation form and same-origin POST.

To share one registered callback between applications, point the provider at an existing HTTPS virtual host and give it a unique callback path.

```nix
services.gate.oidc.providers.company = {
  issuer = "https://id.example.net/oauth2/openid/company";
  clientId = "company";
  clientSecretFile = "/run/secrets/company-oidc";
  signingAlgorithm = "ES256"; # The default is RS256.
  sharedCallback = { host = "login.example.net"; path = "/oauth2/callback"; };
};
```

When upgrading from 0.1, remove `legacyIdentityHeaders`, `legacyUserClaim` and `legacyEmailClaim`. Set `passIdentity = true` for applications that need identity, and configure them to use `X-Gate-Issuer` and `X-Gate-Subject` together. Gate no longer supplies user or email aliases. RS256 sites using the default callback require a fresh login after the upgrade.

Register `https://login.example.net/oauth2/callback` with the provider. The callback host can return 404 for its other paths. Gate returns a single-use ticket to the initiating application's canonical origin. That origin checks its browser cookie before Gate exchanges the authorization code and creates the local session. An existing provider SSO session can carry a user through subsequent application logins.

To retain an existing OAuth2 Proxy deployment, define a policy with `forwardAuth.checkUrl` pointing at its internal auth endpoint and `forwardAuth.loginPath` pointing at the local sign-in route. An optional `forwardAuth.unixSocket` selects a Unix transport. A 2xx check admits the request. A 401 starts login on eligible routes and a 403 denies access. With `passIdentity`, the policy name is the issuer and the returned user is the subject. A protected route can set `passAuthorization = true` when an authenticated application also expects its own authorization header. The auth check itself receives the session cookies. Grant socket access via `services.gate.supplementaryGroups`.

### Session renewal

Gate can keep a browser signed in through a short ID token lifetime. These
are the defaults for each provider.

```nix
services.gate.oidc.providers.company.session = {
  maxAge = "7d";
  idleTimeout = "24h";
  refresh = {
    enable = true;
    beforeExpiry = "2m";
  };
};
```

Use a positive whole number followed by `s`, `m`, `h` or `d`. The maximum age
runs from login. Only an authenticated request updates the idle timer. Both
limits apply independently, and the provider can end the grant earlier.

For a 15-minute ID token, the first protected request after minute 13 can
renew the identity. If the browser stays quiet until minute 20, that request
can still renew it. Gate makes no periodic requests on behalf of idle users.
The refresh window is at most half the token's remaining lifetime when Gate
receives it. An open WebSocket does not generate new authentication checks.
A reconnect performs the same check as an HTTP request.

The provider must issue a refresh token at login and a signed ID token on
refresh. Check the provider's client settings and requested scopes. Gate
does not add `offline_access` automatically. If no refresh token is issued
or you set `refresh.enable = false`, the browser session ends by the initial
ID token's expiry. Each hostname keeps its own opaque cookie, even when
several hosts share a callback.

- After a successful refresh, Gate applies the new groups to the waiting
  requests. A user who lost a required group receives 403.
- If the issuer rejects the grant or the new ID token is missing or invalid,
  Gate ends that session. Eligible page loads start a new login. API requests
  and WebSocket handshakes receive 401.
- If the issuer is temporarily unavailable, an unexpired identity still
  works. After ID token expiry, Gate returns 503 until it can refresh. A
  three-second retry delay limits requests to the issuer. Logout remains local.

Gate stores refresh tokens encrypted in the private session database. The
encryption key derives from the provider's client secret. Protect both the
secret and database backups. Rotating the client secret requires a new login
when Gate next tries to renew an older grant.

On upgrade, existing 0.3 sessions keep their previous deadlines. The next
login can obtain a refresh token. A rollback to 0.3 cannot read the new
session records and requires another sign-in.

## Routing and qualification

Gate opens each configured file root on first use and keeps the directory handle until restart. Changes to files inside it are visible immediately. Restart Gate if you replace the root directory, change its symlink target or mount a different filesystem over it. Gate serves a single byte range on GET and sends the full representation for a multi-range request. HEAD returns the headers for the full file.

For resumable downloads, send the original strong ETag in `If-Range`. A stale
or weak tag, a date or multiple validators cause Gate to ignore the range and
send the complete file. A matching `If-None-Match` takes precedence and returns
304 with the file's cache policy. The generated ETag format changes in this
release, so cached files may need one full fetch after an upgrade.

Literal exact routes take precedence, followed by the ordered `virtualHosts.<host>.patterns` regex list and then the longest segment-prefix. Regex routes support capture expansion in rewrites, redirects and file paths. Input identity headers and Gate cookies are stripped before application forwarding.

Literal locations, `excludePrefix` entries and table prefixes may contain non-ASCII characters. They match the percent-encoded request path, so `locations."/café"` serves `/caf%C3%A9`. Patterns must be written against the encoded path, for example `^/caf%C3%A9/(.*)$`.

### Route compilation errors

Every host's routes compile into the proxy binary. A host that cannot compile fails the system build with a message that names the host and the fix. A host with too many native branches suggests a table:

```text
Gate cannot compile the routes of virtual host "app.example.net".
  The native selector for 41230 DFA states exceeds 4 MiB of generated Rust.
  Compile the whole host as a lookup table:
    services.gate.virtualHosts."app.example.net".routing.tablePrefixes = [ "/" ];
  or list only its largest subtrees, for example [ "/api" ].
```

A pattern the compiler cannot express names the pattern and a rewrite:

```text
Gate cannot compile the routes of virtual host "app.example.net".
  The pattern "^/word\\b" uses a word boundary (\b or \B), which Gate's route compiler does not support.
  Spell the boundary out instead. For example, write ^/word(?:[^A-Za-z0-9_]|$) instead of ^/word\b.
```

An automaton that is too large says that a table cannot help and lists the host's patterns. Anchor unanchored patterns with `^`, or replace them with locations and `excludePrefix`.

The [design specification](../DESIGN.md) covers compilation, routing, authentication and certificate rotation. The module definitions are in [nix/module.nix](../nix/module.nix). The test configurations are runnable fixtures for plain HTTP, TLS, QUIC, DNS issuance and OIDC. Run `nix flake check -L` on Linux with KVM. A production migration requires testing the actual application's routes, upstream permissions, authentication integration and cutover plan.

## Operational settings

| Setting | Behavior |
| --- | --- |
| `listeners.<name>.http3` | Binds UDP on the TLS port. TCP clients receive an Alt-Svc advertisement. |
| `listeners.<name>.redirectPlainHTTP` | Redirects a cleartext request on the TLS port to the declared canonical origin with status 307. |
| `listeners.<name>.compressionLevel` | Enables upstream response compression when positive. Zero disables it. |
| `upstreams.<name>.endpoints` | Accepts TCP addresses or Unix sockets. Multiple endpoints rotate in declaration order. HTTPS pools require a verification name and can supply a private CA. |
| `locations.<path>.websocket` | Allows HTTP/1.1 WebSocket upgrades. Ordinary response bodies, including server-sent events, stream through the proxy. |
| `locations.<path>.signedLink` | Validates an expiring nginx-compatible download signature. File routes can use `file.downloadNameParameter` for an attachment filename. |
| `locations.<path>.clientNetworks` | Restricts access by the connecting peer's IP. A client-supplied forwarding header cannot grant access. |

Publish a new system generation for routing or authorization changes. Use a certificate reload for renewal. On first boot a TLS host becomes available once its certificate validates. A failed renewal retains the last verified pair until expiry. HTTP is available independently of certificate issuance. A service restart interrupts connections and persistent native sessions remain available for subsequent requests.

## Security checks and deployment responsibilities

The [test suite](../CONTRIBUTING.md) checks these controls in disposable configurations. Review the corresponding deployment settings when changing a host.

| Area | Automated check | Deployment responsibility |
| --- | --- | --- |
| Process privileges | The renderer checks the dedicated user and group, restrictive umask, protected filesystem and home directories, private temporary storage and no new privileges. The high-port fixture requests no capabilities. | Review local service overrides and supplementary groups. Gate requests `CAP_NET_BIND_SERVICE` for low ports. |
| Credentials and sessions | The renderer checks systemd credential delivery and rejects a signing key path inside the Nix store. The login VM checks ownership and mode `0700` on the runtime and state directories. | Keep key material outside the flake and restrict access to the credential sources and state backups. |
| Request targets | Tests compare the upstream request target and redirect location across HTTP/1.1, HTTP/2 and HTTP/3. | Review the configured redirect destinations and the query data they will receive. |
| Identity | The login VM exercises group restrictions, concurrent sessions, logout, restart and forward authentication. | Check provider claims and restrict direct access to applications that trust identity headers. |
| TLS | The VMs check upstream certificate validation and DNS-01 renewal with an open connection, including retention of the last verified certificate after an invalid replacement. | Verify real certificate names, trust roots, renewal hooks and file permissions. |
