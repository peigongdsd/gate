---
title: Connection lifecycle and timeouts
description: Configurable and fixed timeouts across downstream HTTP/1.1, HTTP/2, HTTP/3, upstreams, WebSockets, auth checks, and graceful shutdown.
---

Gate exposes duration-based timeout controls under `services.gate.defaults`
with per-listener and per-upstream overrides, alongside fixed internal limits
for HTTP/3, authentication calls, and shutdown draining.

## Duration syntax and inheritance

Timeout options accept positive integer durations with a unit suffix: `s`
(seconds), `m` (minutes), `h` (hours), or `d` (days)—for example `"5s"`,
`"1m"`, `"24h"`, `"7d"`.

Each listener and upstream inherits individual fields from
`services.gate.defaults.listener` and `services.gate.defaults.upstream`.
Overriding one field on a specific upstream (such as `ioTimeout`) keeps the
site-wide defaults for its sibling fields (`connectTimeout`, `keepaliveTimeout`,
`websocketIoTimeout`).

## Configurable timeouts

| Option | Default | Scope | Where enforced |
| --- | --- | --- | --- |
| `http1IdleTimeout` | `"1m"` | Listener | Caps HTTP/1.1 downstream keep-alive idle timeout in `early_request_filter`. |
| `http2IdleTimeout` | `"1m"` | Listener | Pingora HTTP/2 downstream `h2_idle_timeout`. |
| `connectTimeout` | `"5s"` | Upstream | Bounds both DNS `lookup_host` and TCP/TLS connection establishment. |
| `ioTimeout` | `"1m"` | Upstream | Upstream `read_timeout` and `write_timeout` for normal HTTP requests. |
| `keepaliveTimeout` | `"1m"` | Upstream | Idle timeout for pooled upstream keep-alive connections. |
| `websocketIoTimeout` | `"1h"` | Upstream | Backend reads and writes on WebSocket requests, plus client reads and writes after a successful upgrade. |

## Fixed internal timeouts

| Subsystem | Timeout / Limit | Behavior on expiry |
| --- | --- | --- |
| Systemd readiness (`ready::notify`) | `25s` (polled every `100ms`) | Logs error and exits with code `1` (before systemd's `TimeoutStartSec = 35`). |
| Graceful shutdown (`ServerConf`) | `5s` grace + `30s` drain | Stops accepting new connections, drains active requests, then exits (within `TimeoutStopSec = 45`). |
| Plain HTTP on TLS port (`redirectPlainHTTP`) | `5s` first byte, `5s` headers | Closes connection before TLS handshake. |
| HTTP/3 handshake, idle (no streams), header wait | `30s` | Closes idle QUIC connection. |
| HTTP/3 QUIC transport keep-alive | `5s` | Sends QUIC keep-alive PING. |
| HTTP/3 request body read, response write, drain | `60s` | Aborts stalled HTTP/3 stream. |
| HTTP/3 connection retirement (`RESET_BUDGET = 64`) | `60s` drain, then `max(3 × rtt, 1s)` | Sends `GOAWAY` after 64 local stream resets and drains active streams cleanly. |
| Forward authentication (`checkUrl`) | `5s` | Returns `503 Service Unavailable`. |
| Native OIDC HTTP calls (discovery, token, UserInfo) | `10s` | Discovery negative-cached for `3s`; renewal sets `3s` backoff or returns `503`. |
| Control socket (`control.sock`) | `2s` server / `30s` client | Aborts stalled `status` or `reload-certificates` command. |
| Certificate background refresh | `60s` interval | Retries on next tick, keeping previous valid certs active. |
| Device-bound listener poll | `1s` interval | Detects interface creation or recreation within 1 second. |

## Upstream connection pooling and retries

- **Keep-alive FD budget:** at startup, Gate queries `RLIMIT_NOFILE`, caps its
  upstream idle pool budget at `(RLIMIT_NOFILE / 4).min(256)`, and divides it
  evenly across all TCP and HTTP/3 connectors (at least `1` slot each).
- **Load balancing:** single-endpoint pools avoid atomics; multi-endpoint pools
  use lock-free round-robin (`AtomicUsize`).
- **Retry semantics:** Gate retries **only** during connection establishment
  (`ConnectRefused`, `ConnectNoRoute`, `ConnectTimedout`, `ConnectError`) up to
  `4` times across the DNS-resolved IP addresses of the **same** selected
  endpoint. It never retries across different `endpoints` entries and never
  retries after a connection has been established (`error_while_proxy` always
  disables retries).

## See also

- [Defaults reference](/gate/reference/defaults/)
- [Listeners reference](/gate/reference/listeners/)
- [Upstreams reference](/gate/reference/upstreams/)
- [HTTP/3 implementation internals](/gate/internals/http3/)
