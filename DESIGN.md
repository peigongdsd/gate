# Gate design

A NixOS configuration chooses the listeners, applications and access policies of one system-wide proxy. The NixOS module is the public interface. Administrators can distribute host declarations across their application modules using ordinary NixOS option merging.

## Build and activation

1. Import `gate.nixosModules.gate` and enable `services.gate`. Each virtual host declares its canonical public origin, listener names, default access policy and routes.
2. Evaluation resolves route, pool, policy and certificate references, and checks listener conflicts. The renderer produces a Rust module of static, typed tables. The generated source is available as `config.system.build.gateSource`.
3. Crane builds the locked Rust dependency graph separately, then compiles the site tables and proxy implementation. Both stages use Cargo's release profile with optimization level 3, ThinLTO and one codegen unit per crate. The resulting `config.system.build.gate` derivation includes paths to referenced Nix store assets. The executable's `describe` command prints a SHA-256 digest of its source configuration and a routing inventory.
4. The generation's systemd unit runs that executable as the dedicated Gate user. It uses low-port capabilities only when the listener set needs them. Readiness covers required IP sockets. An absent Tailscale interface can come online later. Certificate availability is tracked separately so DNS issuance can complete after boot.
5. A site or policy change produces another binary. System-generation rollback restores the previous executable. The ACME directory and redb state follow their own lifetimes.

## The Nix to Rust boundary

| Responsibility | Owner | Contract |
| --- | --- | --- |
| Merge declarations and validate references | [NixOS module](nix/module.nix) | Each route selects one action. A host can use several policies for one native provider or use forward authentication. Aliases must be unique on each listener. |
| Render configuration as data | [Site renderer](nix/render.nix) and [Rust syntax helpers](nix/rust.nix) | Attribute sets render in key order. Lists retain declaration order. Configuration strings pass through one Rust literal encoder that preserves Nix store references. |
| Define the compiled representation | [Rust model](src/model.rs) | Enum variants carry the data for a match, an action, or an authentication backend. The compiler checks the handlers and the CLI inventory against these variants. |
| Index literal paths | [Path index](src/index.rs) | Rust builds one compressed radix tree per virtual host during constant evaluation. Its nodes refer to the original path bytes and host-local route IDs. |
| Compile paths | [Build script](build.rs) and [route compiler](gate-codegen/src/lib.rs) | Cargo reads the same typed site as the binary and generates Rust selectors. Each selector returns a host-local route ID or a miss. |
| Prepare runtime values | [Routing](src/routing.rs) | Gate parses networks and origins, prepares HTTP/3 advertisements and compiles ordered regexes once before serving requests. |

Nix emits each named table in key order and resolves references to typed IDs in that table. Each listener maps canonical hostnames and aliases to host IDs. Shared callback paths map to provider IDs within their host. IDs can change between builds, so Gate keeps them out of persistent session records.

Each host's literal paths appear in byte order, followed by regexes in declaration order. The Rust compiler checks this invariant and builds the literal index from those same route declarations. No serialized copy or runtime tree builder is needed. The configured package runs Cargo tests against the generated site, so invalid origins, regexes, client networks, header declarations and forward-auth URLs can fail the build with deployment credentials still offline.

At startup, workers share the compiled tables and the runtime values prepared from them. The daemon also opens the credentials, certificate files and redb state that belong to the deployment. The renderer check compiles a synthetic site and reads its Rust values back, including Unicode, literal backslashes, capture substitutions and a referenced store file.

## Compiling paths

The selection rule is the same for every host. Ignore a route if any of its
`excludePrefix` strings matches the beginning of the full normalized path.
An eligible exact location wins, followed by the first matching pattern in
declaration order, then the longest eligible segment prefix. A prefix ending
in a slash requires that slash. For example, `/docs` matches `/docs/pages`
and skips `/docs-extra`. If `/docs/pages/` excludes `/docs/pages/raw`, the
parent `/docs` can still win for `/docs/pages/raw/file`.

With the default `routing.tablePrefixes = [ ];`, a literal-only host uses
its radix tree. For a host with patterns, Gate compiles all locations,
patterns and exclusions together into a deterministic finite automaton
(DFA). It emits native Rust branches by default. To move selected subtrees
into a compact transition table, set one option on the host.

```nix
services.gate.virtualHosts."app.example.net".routing.tablePrefixes = [
  "/ap"
  "/assets"
];
```

These hints need no corresponding location. They create no routes and
change no policies. Use canonical ASCII paths without a trailing slash.
`[ "/" ]` selects a table for the whole host. Child hints under an existing
hint and duplicate entries have no further effect.

| Request path | With the hints above |
| --- | --- |
| `/ap` | Return the answer already known at this boundary. |
| `/ap/`, `/ap/x` | Continue in the table after consuming `/ap/`. |
| `/api`, `/api/x`, `/ap-1` | Keep executing native branches. |
| `/assets/x` | Enter the same table at the row reached through `/assets/`. |

The [compiler](gate-codegen/src/automaton.rs) lowers the parsed expressions
to a Thompson NFA, then computes reachable sets of active states. At each
boundary it evaluates end assertions separately and records the winning
route if input stops there. This lets a later byte invalidate an exact
match without losing a parent prefix or a partially matched pattern.
Minimization groups states by both their answer and their transitions.

The [splitter](gate-codegen/src/plan.rs) pairs each state with progress
through a trie of the requested prefixes. Two paths can share a minimized
state and still need different code. At a handoff the table starts in the
state already reached by the entire path so far. The compiler verifies
that minimization and splitting preserve the initial state, every
end-of-input answer and every ASCII transition under the corresponding
state maps. Both [emitters](gate-codegen/src/emit.rs) use that checked graph.

The selected route still owns the action and access policy. When its
template uses a dollar expansion, Gate extracts captures with the winning
regex on the complete path. If that match fails, the request fails instead
of moving to a lower-priority route.

`gate describe` reports `radix`, `native`, `hybrid`, `table` or `ordered`
for each host. Non-ASCII input always uses the original radix and ordered
regex matcher. Unsupported assertions such as word boundaries, or a
compiler limit such as 4,096 DFA states or 4 MiB of generated Rust per
host, retain the complete original matcher with a build warning. An
explicit table request in that situation fails the build. Invalid regexes
also fail the configured package build.

## Concurrency

[Ingress](src/ingress.rs) registers once with Pingora. Its work-stealing runtime uses the smaller of 16 and the available CPU count. All TCP listeners and private HTTP/3 bridges share these workers. Each keeps its own gateway, hostname bindings, transport callbacks, compression settings, upstream connections and round-robin counters. Adding a listener adds accept tasks without allocating another Pingora worker pool. Busy listeners can compete for CPU time.

An unrestricted listener uses Pingora's inherited TCP socket table and, for HTTP/3, a separate two-worker Quinn runtime. A failed bind on these listeners causes Gate to exit so systemd can restart it.

[Device-bound listeners](src/device.rs) use Linux `SO_BINDTODEVICE` on both TCP and UDP before binding. Each interface gets its own Pingora descriptor table because Pingora keys descriptors by address and port. This allows distinct interfaces to bind the same wildcard address and port. Device-bound Quinn endpoints share the ingress runtime. A listener's HTTP/3 bridge stays up across device changes.

A task checks each configured device's kernel index once a second. When the index disappears or changes, the task shuts down that device's accept loops and opens new sockets when the device returns. It never falls back to an unrestricted socket. `gate status` reports the state of each device and the loaded TLS hosts. The state lock is used only for transitions, readiness and status.

## Request handling

TCP accepts HTTP/1.1 and negotiates HTTP/2 over TLS. An optional UDP endpoint accepts HTTP/3. QUIC verifies request authority against SNI and passes the request with its observed client address over a private listener-specific Unix socket. Both transports use Pingora's routing and authorization hooks.

TCP certificate selection, request authority and plaintext redirects use the receiving listener's hostname index. A TLS handshake records the name the client used, its canonical public port and the listener's HTTP/3 advertisement. An alias can therefore belong to different hosts on disjoint listeners. Gate checks the request authority and port, then normalizes the path before matching. Shared OIDC callbacks and reserved Gate endpoints are handled before application routing.

A route has one action. It can proxy to a named pool, serve a confined file, redirect, or send a local status. Routes inherit host access policy and can explicitly override it. Unknown hosts and unmatched paths are rejected. Headers from clients cannot supply a verified user identity or client IP.

TCP and QUIC use rustls with the same SNI certificate resolver and the default server session resumption settings. Reload checks the chain against its trust roots, verifies every configured DNS name, and checks that the private key matches. Full handshakes check the current chain's validity interval and present that chain. A resumed connection can continue without receiving a new certificate. To verify a renewal, use a fresh client with no cached TLS session.

A pool with one endpoint selects it directly. For larger pools, workers in each gateway share one atomic round-robin counter per pool. Connection retries keep the selected endpoint and try the next resolved address. Backend connections use a per-pool reuse key, verification name and trust roots. Streaming bodies retain backpressure. HTTP/1.1 upgrades require an enabled WebSocket route. Native access logs identify the configured host, route and response status. They omit bearer credentials, callback query strings and request bodies.

## Identity and keys

Native OIDC uses the Rust OpenID Connect client directly inside Pingora. The default HTTPS callback shares the application's canonical origin. A provider may instead register one callback on a designated Gate virtual host. At that endpoint Gate atomically replaces the pending state with a random ticket and keeps the authorization code in the same expiring redb record. The browser follows the ticket to the originating host from the compiled configuration. Only the original browser cookie can redeem it there. A short-lived transaction binds the browser cookie, code verifier, nonce and return target. The callback consumes the transaction once, validates the ID token and stores a locally scoped identity. Application access can require group membership from the validated token. An opaque session cookie refers to a hashed database key. Sessions expire after 30 minutes idle and at the earlier of token expiry or eight hours. Membership changes at the provider take effect on a new login or session expiry. Gate supports one native provider per host.

The daemon opens one redb handle. Login and logout transitions commit durably before Gate returns success. Each native OIDC session lookup reads the session from redb. Gate keeps at most 256 pending last-seen timestamps, coalescing repeated activity for the same session. A worker flushes them every five seconds and prunes expired sessions and pending logins every five minutes. A crash can lose recent activity and cause slightly earlier idle expiry.

Gate reads the pending timestamp before opening its database snapshot. A flush takes a copy of the pending timestamps and leaves them visible to readers through commit. It updates only existing records and keeps the latest time, so logout wins and activity never moves backward. After a successful commit, Gate removes only timestamps that still match the copy. Newer activity and failed batches remain available for the next flush. Expiry checks during a prune use the time of the batch snapshot.

Provider discovery and signing-key retrieval share a five-minute cache per configured provider. Concurrent logins for that provider share a refresh. Other providers can discover or use their own metadata while that refresh is in flight.

A deployment can instead retain an existing OAuth2 Proxy and its cookies through a forward-auth policy. The check endpoint is a trusted backend. An unsuccessful check cannot authorize an upstream request. Backend listeners accepting identity headers must be reachable only through the proxy or a separately trusted path.

ACME account state, DNS provider credentials and renewal belong to nixpkgs. Gate reads the resulting chain and private key with the certificate's configured group. The renewal hook asks Gate to validate and publish the replacement. TCP and QUIC select from the same in-memory certificate set. A malformed replacement leaves the previous verified pair available through its validity period. The process also reconciles files every minute.

OIDC client secrets and signed-link keys enter via systemd credentials. Certificate keys, credential contents, transient login codes and session database contents are outside the compiled site. Certificate and credential paths are part of it.

## Performance boundaries

Gate uses binary search for hostnames on a listener and shared callback paths on a host. Pools, access policies, providers and parsed networks are addressed by ID. The radix tree follows one path through contiguous arrays of nodes. A compiled DFA takes at most one transition per path byte, with no allocation or separate exclusion scan. Native branches trade instruction space for direct comparisons. Table lookups use a byte class and a row offset. Captures, the ASCII check, fallback matching and the selected action have their own costs.

The following historical results cover the earlier move from linear scans to startup-built indexes, before compile-time radix trees. A loopback comparison against revision `61621d6` measured serial HTTP/1.1 requests to local status routes. Half hit a rotating exact route on the last host and half fell through to its 404 prefix. The client and single-worker server ran on separate cores with access logging disabled. Each value is the median of three runs of 6,800 requests after warm-up.

| Hosts | Exact routes on the active host | Gate CPU per request, previous → indexed | Client p95, previous → indexed |
| ---: | ---: | ---: | ---: |
| 3 | 4 | 43.7 → 40.8 µs | 207 → 200 µs |
| 128 | 1,024 | 55.4 → 42.2 µs | 231 → 214 µs |

Each HTTP/3 stream opens a private Unix connection and runs an HTTP/1 bridge exchange. This gives QUIC the same Pingora policy path and backpressure as TCP. Comparing HTTP/2 and HTTP/3 under the same upstream load measures the cost of the two transport paths. Profiling Unix socket setup and stream forwarding can then identify the bridge’s share.

The activity map uses a read/write lock for lookups, updates, snapshots and cleanup. Gate releases that lock before database I/O and identity decoding. When the map is full, a request for another session waits for redb's writer and checks for space again. If the map is still full, the request writes its timestamp alongside the batch in the same transaction. Requests for sessions already in the map can keep updating their timestamps during that wait.

## Compatibility and operating boundaries

Gate has a typed routing model. Port application routes deliberately, including authentication callbacks, static aliases, websocket access, trusted upstream TLS and custom headers. Forward-auth sign-in and local redirects may have different intermediate responses from an nginx named location. Long-lived connections survive certificate renewal. Replacing the executable requires a service restart.

The current deployment model is a single Linux host with local redb session storage. HTTP/3 supports ordinary HTTP request/response streaming. WebSocket upgrades use HTTP/1.1. DNS lookups for named backends use the system resolver. Gate tries up to four returned addresses on transport connection failure. Once connected, it never replays the request. The public VM fixtures cover independent protocol and login contracts. A host migration additionally needs the configured executable, its real file and socket permissions, representative application flows, and an earlier bootable generation available for rollback.
