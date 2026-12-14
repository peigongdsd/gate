# Gate design

A NixOS configuration chooses the listeners, applications and access policies of one system-wide proxy. The NixOS module is the public interface. Administrators can distribute host declarations across their application modules using ordinary NixOS option merging.

## Build and activation

1. Import `gate.nixosModules.gate` and enable `services.gate`. Each virtual host declares its canonical public origin, listener names, default access policy and routes.
2. Evaluation resolves route, pool, policy and certificate references, and checks listener conflicts. The renderer produces a Rust module of static, typed tables. The generated source is available as `config.system.build.gateSource`.
3. Crane builds the locked Rust dependency graph separately, then compiles the site tables and proxy implementation. Both stages use Cargo's release profile with optimization level 3, ThinLTO and one codegen unit per crate. The resulting `config.system.build.gate` derivation includes paths to referenced Nix store assets. The executable's `describe` command prints a SHA-256 digest of its source configuration and a routing inventory.
4. The generation's systemd unit runs that executable as the dedicated Gate user. It uses low-port capabilities only when the listener set needs them. Readiness covers all unscoped listeners and device bindings explicitly marked as required. Certificate availability is tracked separately so DNS issuance can complete after boot.
5. A site or policy change produces another binary. System-generation rollback restores the previous executable. The ACME directory and redb state follow their own lifetimes.

## The Nix to Rust boundary

| Responsibility | Owner | Contract |
| --- | --- | --- |
| Merge declarations and validate references | [NixOS module](nix/module.nix) | Each route selects one action. A host can use several policies for one native provider or use forward authentication. Aliases must be unique on each listener. |
| Resolve durations | [Timeout options](nix/timeouts.nix) | Each listener and upstream inherits defaults per field. The renderer converts durations, including OIDC session settings, to integer seconds. Equivalent spellings such as `60s` and `1m` produce the same Rust source. |
| Render configuration as data | [Site renderer](nix/render.nix) and [Rust syntax helpers](nix/rust.nix) | Attribute sets render in key order. Lists retain declaration order. Configuration strings pass through one Rust literal encoder that preserves Nix store references. |
| Define the compiled representation | [Rust model](src/model.rs) | Enum variants carry the data for a match, an action, or an authentication backend. The compiler checks the handlers and the CLI inventory against these variants. |
| Compile paths | [Build script](build.rs) and [route compiler](gate-codegen/src/lib.rs) | Cargo reads the same typed site as the binary and generates one Rust selector per host. The selector returns a miss or a host-local route ID with any needed capture spans. A host that cannot compile fails the build with an explanation. |
| Prepare runtime values | [Routing](src/routing.rs) | Gate parses networks and origins and prepares HTTP/3 advertisements. Regex compilation and replacement parsing happen at build time. |

Nix emits each named table in key order and resolves references to typed IDs in that table. Each listener maps canonical hostnames and aliases to host IDs. Shared callback paths map to provider IDs within their host. IDs can change between builds, so Gate keeps them out of persistent session records.

Each host's literal locations appear in key order, followed by patterns in declaration order. The route compiler ranks them itself, so only the order of patterns carries meaning. No serialized copy or runtime builder is needed. The configured package runs Cargo tests against the generated site, so invalid origins, regexes, client networks, header declarations and forward-auth URLs can fail the build with deployment credentials still offline.

At startup, workers share the compiled tables and the runtime values prepared from them. The daemon also opens the credentials, certificate files and redb state that belong to the deployment. The renderer check compiles a synthetic site and reads its Rust values back, including Unicode, literal backslashes, capture substitutions and a referenced store file.

## Compiling paths

The selection rule is the same for every host. Ignore a route if any of its
`excludePrefix` strings matches the beginning of the full normalized path.
An eligible exact location wins, followed by the first matching pattern in
declaration order, then the longest eligible segment prefix. A prefix ending
in a slash requires that slash. For example, `/docs` matches `/docs/pages`
and skips `/docs-extra`. If `/docs/pages/` excludes `/docs/pages/raw`, the
parent `/docs` can still win for `/docs/pages/raw/file`.

Every host's locations, patterns and exclusions compile together into one
deterministic finite automaton (DFA). Literal locations share an anchored
byte trie. The [compiler](gate-codegen/src/automaton.rs) lowers patterns to
a Thompson NFA and computes reachable sets of active states. At each boundary
it evaluates end assertions separately and records the winning route if
input stops there. This lets a later byte invalidate an exact match without
losing a parent prefix or a partially matched pattern. Once a rule has
matched for good and can no longer be excluded, the sets drop every rule it
outranks, which keeps them close to the minimal machine. Minimization groups
states by both their answer and their transitions.

Routed paths are ASCII. Gate keeps every byte outside the unreserved set
percent-encoded, including non-ASCII bytes that a client sent raw. Literal
locations, `excludePrefix` entries and table prefixes may contain non-ASCII
characters: they match the percent-encoded request path, so
`locations."/café"` matches `/caf%C3%A9`. Patterns must be ASCII and match
the encoded path directly. The build error shows the encoded spelling.

By default the DFA is emitted as native Rust branches. To move selected
subtrees into a compact transition table, list them on the host.

```nix
services.gate.virtualHosts."app.example.net".routing.tablePrefixes = [
  "/ap"
  "/assets"
];
```

These hints need no corresponding location. They create no routes and
change no policies. Use paths without a trailing slash. `[ "/" ]` selects a
table for the whole host. Child hints under an existing hint and duplicate
entries have no further effect.

| Request path | With the hints above |
| --- | --- |
| `/ap` | Return the answer already known at this boundary. |
| `/ap/`, `/ap/x` | Continue in the table after consuming `/ap/`. |
| `/api`, `/api/x`, `/ap-1` | Keep executing native branches. |
| `/assets/x` | Enter the same table at the row reached through `/assets/`. |

The [splitter](gate-codegen/src/plan.rs) pairs each state with progress
through a trie of the requested prefixes. Two paths can share a minimized
state and still need different code. At a handoff the table starts in the
state already reached by the entire path so far. The compiler verifies
that minimization and splitting preserve the initial state, every
end-of-input answer and every ASCII transition under the corresponding
state maps. Hosts without reachable capture references use the
[plain emitter](gate-codegen/src/emit.rs).

### Single-pass captures

When a regex rewrite, redirect or relative file path reads capture groups,
the [tagged compiler](gate-codegen/src/tagged/mod.rs) augments the host DFA
with ordered Thompson searches. Gate's route order determines the winner.
Within one pattern, Rust's leftmost-first order determines the submatches.
At each boundary, only patterns that could win on some suffix need tracking.

The resulting selector traverses the canonical path once. It records
absolute offsets in a stack-local register bank. An edge reads the previous
bank before writing the next one. A native-to-table transition carries the
bank and the absolute cursor across the boundary. Returning early is safe
when every printable byte loops back without changing any live register.
The route alone can settle sooner than a greedy capture.

The compiler checks each register projection against every incoming transfer.
It refines states within the existing route DFA and keeps the last complete
graph if an optional pass runs out of budget. The two emitters use the
same generated parallel assignments. Tagged tables pack the destination
and assignment ID into a byte literal in the executable.

Only the winning spans survive authorization. [Expansion](src/routing/captures.rs)
interpolates the template once, then replaces `{path}` in the concatenated
text. Existing action checks and query handling follow. Two spans fit inline.
Larger outputs allocate once. The [specification](docs/tdfa-spec.md) gives
the construction, proof assumptions and finite verification procedure.

`gate describe` prints `routing native`, or `routing table` followed by the
host's table prefixes.

There is no fallback matcher. A host that cannot compile fails the build,
and the message names the host and the fix. Only one failure is solved by
a table.

| Failure | Does `tablePrefixes` help? |
| --- | --- |
| Native Rust for the host exceeds 4 MiB | Yes. The message suggests `[ "/" ]` or the largest subtrees. |
| The table exceeds 4 Mi cells | No. Reduce or split the host's routes. |
| More than 65,536 DFA states, or the NFA or subset construction budget | No. A table encodes the same automaton. Unanchored patterns are the usual cause. |
| More than 4,096 routes on one host | No. Split the host's routes. |
| Tagged state, construction or register budget | No. Simplify competing patterns or split the host. Gate allows up to 256 live registers and 256 distinct group references per action. |
| Word boundaries (`\b`, `\B`) | No. Spell the boundary out, for example `^/word(?:[^A-Za-z0-9_]\|$)`. |
| Invalid regex, or a non-ASCII pattern | No. Fix the pattern. |

Measured on the compiler's own tests, 1,024 literal routes compile natively
to about 320 KB of Rust, and 4,096 compile as a table in under a second.

## Concurrency

[Ingress](src/ingress.rs) registers once with Pingora. Its work-stealing runtime uses the smaller of 16 and the available CPU count. TCP and QUIC share these workers. Every HTTP/3 listener has one long-lived proxy and upstream connector shared across its devices. Gate budgets idle upstream sockets across these connectors and the TCP services. Adding a listener adds accept tasks without allocating another Pingora worker pool. Busy listeners can compete for CPU time.

An unrestricted listener binds its UDP endpoints before starting its Pingora TCP service. Gate checks the process's own listening TCP sockets for readiness. A failed unrestricted bind causes Gate to exit so systemd can restart it.

[Binding resolution](nix/transports.nix) happens during Nix evaluation. Named transports select explicit devices or derive an interface from Tailscale, a named Nebula network or Yggdrasil. The Tailscale and Yggdrasil shortcuts share the same resolver. Several transports may describe the same devices. Gate checks for overlapping sockets after it combines each binding with its listener's port. Firewall rules and generated Rust scopes use those same resolved bindings.

An optional device reports its first binding result before readiness. A required one must be active on every configured address.

[Device-bound listeners](src/device.rs) use Linux `SO_BINDTODEVICE` on both TCP and UDP before binding. Each interface gets its own Pingora descriptor table because Pingora keys descriptors by address and port. This allows distinct interfaces to bind the same wildcard address and port. A binding becomes active after Gate binds TCP and any UDP sockets and verifies the interface index again. Device replacement retires the endpoints while retaining the listener's HTTP/3 proxy.

A task checks each configured device's kernel index once a second. When the index disappears or changes, the task shuts down that device's accept loops and opens new sockets when the device returns. It never falls back to an unrestricted socket. `gate status` reports the state of each device and the loaded TLS hosts. The state lock is used only for transitions, readiness and status.

### Connection lifetimes

A client connection belongs to a listener. The next request on that
connection can select another route or upstream, so the current route
cannot determine how long Gate waits for that request.

- **HTTP/1.x.** Pingora recalculates persistence while parsing each request.
  Its keepalive value can be `None` (close), `Some(0)` (wait indefinitely)
  or a positive number of seconds. Gate's [early request filter](src/proxy.rs)
  caps unlimited and longer waits before any local or proxied response.
  Pingora retains control of the socket and applies the limit when reading
  the next request. Disabled reuse and shorter limits survive unchanged.
- **HTTP/2.** [Ingress](src/ingress.rs) sets Pingora's `h2_idle_timeout`.
  The connection becomes idle when the last active stream finishes.
- **HTTP/3.** [QUIC ingress](src/quic.rs) owns the stream tasks and tracks
  its own idle interval, described below.

On the backend side, Gate bounds DNS lookup and sets Pingora's peer options
for connection establishment, reads, writes and pool retention. The
[request checks](src/proxy/request.rs) identify WebSocket upgrades before
[peer selection](src/proxy.rs) chooses the I/O timeout. Ordinary requests
on a WebSocket-enabled route keep the ordinary timeout. See the
[operations guide](docs/operations.md#connection-timeouts) for defaults.

## Request handling

TCP accepts HTTP/1.1 and negotiates HTTP/2 over TLS. An optional UDP endpoint accepts HTTP/3. [QUIC ingress](src/quic.rs) resolves the TLS server name on the receiving listener. It records that binding in the request extensions and supplies Quinn's observed peer address through Pingora's session API. Both transports use the same authority, port, routing and authorization checks.

[The HTTP/3 session](src/quic/session.rs) isolates Pingora 0.9.1's hidden custom session trait. It feeds decoded requests directly to `HttpServerApp::process_new_http` and streams body chunks back to Quinn. A confirmed request FIN lets Pingora omit chunked framing for an empty HTTP/1.1 upstream request. Trailers never enter the request header map.

[The QUIC transport](src/quic/transport.rs) delegates control streams to h3-quinn. It accepts bidirectional streams directly to capture Quinn's `SendStream::stopped()` before h3 owns the stream. The observer stays paired with that request even when headers arrive out of order. It interrupts a pending proxy operation when the client cancels a response, including while the upstream is silent. The endpoint owns the connection tasks and each connection owns its stream tasks. Dropping an unfinished send stream explicitly resets it to prevent a partial response from receiving a clean FIN.

The pinned h3 library can retain an ID when a request resolver is dropped before it creates its completion guard. Quinn can retain a stop notification when the server resets an incomplete response. Both sets belong to the connection. Gate counts resets once in the transport, then retires that connection after 64 resets. The GOAWAY limit is the first unprocessed request ID. Gate waits for its own stream tasks with a 60-second deadline because the library count can include stale entries. Revisit this budget when updating either library.

QUIC keepalives preserve quiet active requests. Gate separately expires connections when the stream task set stays empty for 30 seconds. Header resolution, body reads, response writes and request draining have deadlines so keepalives cannot keep stalled I/O alive indefinitely.

TCP certificate selection, request authority and plaintext redirects use the receiving listener's hostname index. A TLS handshake records the name the client used, its canonical public port and the listener's HTTP/3 advertisement. An alias can therefore belong to different hosts on disjoint listeners. Gate checks the request authority and port, then normalizes the path before matching. Shared OIDC callbacks and reserved Gate endpoints are handled before application routing.

A route has one action. It can proxy to a named pool, serve a confined file, redirect, or send a local status. Routes inherit host access policy and can explicitly override it. Unknown hosts and unmatched paths are rejected. Headers from clients cannot supply a verified user identity or client IP.

Gate installs a single rustls provider before starting Pingora or creating outbound clients. It prepends the [hybrid key exchange used by Iroh](https://github.com/n0-computer/noq/pull/937) to ring’s default groups. For TLS 1.3, `X25519MLKEM768` combines ring’s X25519 with RustCrypto’s ML-KEM-768. Rustls 0.23.49 prefers the hybrid group on the server even when a client lists X25519 first. Peers that only support classical groups can still connect.

Gate uses `noq-proto` only for its rustls key exchange group. Quinn still handles QUIC and uses the same provider as TCP. This removes the AWS-LC dependency. Ring still includes native C and assembly.

TCP and QUIC use rustls with the same SNI certificate resolver and the default server session resumption settings. Reload checks the chain against its trust roots, verifies every configured DNS name, and checks that the private key matches. Full handshakes check the current chain's validity interval and present that chain. A resumed connection can continue without receiving a new certificate. To verify a renewal, use a fresh client with no cached TLS session.

A pool with one endpoint selects it directly. For larger pools, workers in each gateway share one atomic round-robin counter per pool. Connection retries keep the selected endpoint and try the next resolved address. Backend connections use a per-pool reuse key, verification name and trust roots. Streaming bodies retain backpressure. HTTP/1.1 upgrades require an enabled WebSocket route. Native access logs identify the configured host, route and response status. They omit bearer credentials, callback query strings and request bodies.

## Identity and keys

Native OIDC uses the Rust OpenID Connect client directly inside Pingora. The default HTTPS callback shares the application's canonical origin. A provider may instead register one callback on a designated Gate virtual host. At that endpoint Gate atomically replaces the pending state with a random ticket and keeps the authorization code in the same expiring redb record. The browser follows the ticket to the originating host from the compiled configuration. Only the original browser cookie can redeem it there. A short-lived transaction binds the browser cookie, code verifier, nonce and return target. The callback consumes the transaction once, validates the ID token and stores a locally scoped identity. Application access can require group membership from the validated token. An opaque session cookie refers to a hashed database key. Gate supports one native provider per host.

[Session lifetimes](src/auth/session.rs) separate the signed identity's expiry from the browser's absolute and idle deadlines. A refresh token allows the cookie to live until the fixed maximum age. Otherwise the cookie expires at the earlier of that deadline and ID token expiry. A lookup also applies the current provider limits so shorter limits take effect after a configuration change. The [operator guide](docs/operations.md#session-renewal) covers the defaults and provider requirements.

[Group expressions](nix/groups.nix) are validated during Nix evaluation.
The renderer emits a capture-free Rust function per native policy. The
function accepts a borrowed slice of session groups, compares exact
identifiers and short-circuits `all` and `any`. Omitting the expression
admits any authenticated identity of the configured client. The route
selector supplies a policy ID and never inspects a user's identity.
Authorization adds no network calls, persistent decisions or session
fields. A new policy applies on the next request using the same compatible
session.

[On-demand renewal](src/auth/refresh.rs) shares a single exchange across concurrent TCP and QUIC requests for the same session. Only sessions due for refresh enter the in-flight map. The leader checks the database again after election and runs independently of the initiating connection. No database transaction or map lock spans network I/O. The exchange has a ten-second deadline. Waiters read the committed session again, including its latest groups, before applying their own route policies.

Gate requires a fresh signed ID token during renewal. Login and renewal share issuer, client audience, allowed algorithm and expiry checks. The subject must remain the same. Gate checks the original nonce if the issuer returns it. A rejected grant or invalid identity ends the session. A temporary failure delays another attempt for three seconds and cannot extend the lifetime of the old identity.

The [encrypted grant](src/auth/grant.rs) lives in a separate redb table, outside ordinary request reads and timestamp writes. Gate uses RustCrypto’s HKDF-SHA256 to derive an AES-256-GCM key from the provider's runtime client secret. A random nonce protects each write and the authenticated data includes the session hash and site binding. A rotated token and its identity commit together. If the issuer omits a replacement, the existing grant remains. Logout and pruning remove both records. Local logout needs the session's CSRF value and matching origin even during an issuer outage.

The daemon opens one redb handle. Login and logout transitions commit durably before Gate returns success. Each native OIDC session lookup reads the session from redb. Gate keeps at most 256 pending last-seen timestamps, coalescing repeated activity for the same session. A worker flushes them every five seconds and prunes expired sessions and pending logins every five minutes. A crash can lose recent activity and cause slightly earlier idle expiry.

Gate reads the pending timestamp before opening its database snapshot. A flush takes a copy of the pending timestamps and leaves them visible to readers through commit. It updates only existing records and keeps the latest time, so logout wins and activity never moves backward. After a successful commit, Gate removes only timestamps that still match the copy. Newer activity and failed batches remain available for the next flush. Expiry checks during a prune use the time of the batch snapshot.

Provider discovery and signing-key retrieval share a five-minute cache per configured provider. Concurrent logins for that provider share a refresh. A ten-second deadline covers the lock wait, discovery and key retrieval together. Gate shares failures for three seconds to avoid serial retries during an outage. Other providers can discover or use their own metadata while that refresh is in flight.

A deployment can instead retain an existing OAuth2 Proxy and its cookies through a forward-auth policy. The check endpoint is a trusted backend. An unsuccessful check cannot authorize an upstream request. Backend listeners accepting identity headers must be reachable only through the proxy or a separately trusted path.

ACME account state, DNS provider credentials and renewal belong to nixpkgs. Gate reads the resulting chain and private key with the certificate's configured group. The renewal hook asks Gate to validate and publish the replacement. TCP and QUIC select from the same in-memory certificate set. A malformed replacement leaves the previous verified pair available through its validity period. The process also reconciles files every minute.

OIDC client secrets and signed-link keys enter via systemd credentials. Certificate keys, credential contents, transient login codes and session database contents are outside the compiled site. Certificate and credential paths are part of it.

## Performance boundaries

Gate uses binary search for hostnames on a listener and shared callback paths on a host. Pools, access policies, providers and parsed networks are addressed by ID. A compiled DFA takes at most one transition per path byte, with no allocation or separate exclusion scan. Native branches trade instruction space for direct comparisons. Table lookups use a byte class and a row offset. Captures and the selected action have their own costs. In a microbenchmark of 19 literal routes and 20-byte paths, native selection took about 4 ns and table selection about 7 ns per lookup, against roughly 40 µs of CPU for a whole request.

The following historical results cover the earlier move from linear scans to startup-built indexes, before compiled selectors. A loopback comparison against revision `61621d6` measured serial HTTP/1.1 requests to local status routes. Half hit a rotating exact route on the last host and half fell through to its 404 prefix. The client and single-worker server ran on separate cores with access logging disabled. Each value is the median of three runs of 6,800 requests after warm-up.

| Hosts | Exact routes on the active host | Gate CPU per request, previous → indexed | Client p95, previous → indexed |
| ---: | ---: | ---: | ---: |
| 3 | 4 | 43.7 → 40.8 µs | 207 → 200 µs |
| 128 | 1,024 | 55.4 → 42.2 µs | 231 → 214 µs |

The activity map uses a read/write lock for lookups, updates, snapshots and cleanup. Gate releases that lock before database I/O and identity decoding. When the map is full, a request for another session waits for redb's writer and checks for space again. If the map is still full, the request writes its timestamp alongside the batch in the same transaction. Requests for sessions already in the map can keep updating their timestamps during that wait.

### HTTP/3 adapter measurements

A loopback comparison used the bridge at `de262b7` and the direct adapter.
Both release builds included the same temporary counter around each HTTP/3
request task. One aioquic client reused one QUIC connection for four bursts.
Each burst sent six groups of 16 simultaneous requests for 256 KiB responses.
The HTTP/1.1 backend waited for all 16 requests before replying and closed
each connection after sending its response. Gate access logging was disabled.
Each burst was followed by two seconds idle.

| Measurement | Unix bridge | Direct adapter |
| --- | ---: | ---: |
| Idle descriptors | 21 | 16 |
| Descriptors with 16 upstreams held open | 69 | 32 |
| Gate RSS after the fourth idle interval | 29.5 MiB | 23.2 MiB |
| Mean Gate CPU seconds per GiB | 16.2 | 15.8 |
| Median of four client p99 latencies | 449 ms | 463 ms |
| Active request tasks one second after 16 cancellations | 16 | 0 |
| Open upstreams one second after 16 cancellations | 16 | 0 |

The per-request descriptor increase fell from three to one. The remaining
descriptor is the upstream TCP connection. The cancellation check held all
16 backends silent before headers, sent STOP_SENDING on each response stream
and completed another request on the same connection. The [HTTP/3 VM
checks](tests/http3.py) also cover cancellation mid-body. Timing varied on
the shared host. These measurements support removing the socket pairs and
show prompt cancellation, with no clear latency or CPU advantage.

## Compatibility and operating boundaries

Gate has a typed routing model. Port application routes deliberately, including authentication callbacks, static aliases, websocket access, trusted upstream TLS and custom headers. Forward-auth sign-in and local redirects may have different intermediate responses from an nginx named location. Long-lived connections survive certificate renewal. Replacing the executable requires a service restart.

The current deployment model is a single Linux host with local redb session storage. HTTP/3 supports ordinary HTTP request/response streaming. WebSocket upgrades use HTTP/1.1. DNS lookups for named backends use the system resolver. Gate tries up to four returned addresses on transport connection failure. Once connected, it never replays the request. The public VM fixtures cover independent protocol and login contracts. A host migration additionally needs the configured executable, its real file and socket permissions, representative application flows, and an earlier bootable generation available for rollback.
