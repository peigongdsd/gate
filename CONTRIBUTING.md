# Testing Gate

Use `nix develop` for the pinned Rust toolchain and native dependencies. The
locked workspace requires Rust 1.95 or newer. Before submitting a change run
`cargo fmt --all --check` and
`cargo clippy --locked --workspace --all-targets -- -D clippy::all`.
Both checks are part of `nix flake check`.

After changing module options, regenerate the [options reference](docs/options.md)
with `nix build .#options && cat result > docs/options.md`.
The `options` check compares the committed reference with the module output.

Run the same checks as Gitea from the repository root on Linux. Enable Nix
flakes and make KVM available to the Nix builder and to the user running the
benchmark.

```sh
nix flake check --no-update-lock-file --no-write-lock-file -L
bash tests/benchmark.sh > benchmark.json
```

For a quicker iteration, build a single check, for example
`nix build --no-link -L .#checks.x86_64-linux.render`.

| Check | What it exercises |
| --- | --- |
| `gate` | Release build, generated selector comparisons against an independent matcher, pruning equivalence, compiler limits and build-failure messages, session persistence and upstream selection |
| `render` | Nix option descriptions, invalid declarations, fixed redirect origins, systemd restrictions, credential delivery, generated Rust values and typed references |
| `build-failure` | A host with an unsupported pattern fails the configured build with an explanation |
| `service` | Shared workers, listener isolation, shutdown and bind failure recovery, table handoffs and captures, non-ASCII locations, network restrictions, upstream refusal and recovery, read timeouts and POST delivery after disconnect |
| `login` | Private directory permissions, browser login, concurrent OIDC callbacks, independent sessions and logout across restart, policy enforcement, TLS resumption, concurrent aliases, file ranges, caching and streaming. Checks query preservation and upload limits over HTTP/1.1, HTTP/2 and HTTP/3 |
| `tailscale` | Interface isolation on a shared port, late device creation and replacement, HTTP/1.1 through HTTP/3, independent certificate retrieval and rotation using the Tailscale CLI and a local API fixture |
| `dns01` | Wildcard issuance, renewal with an open connection and recovery from an invalid replacement |

For a quick compiler check, run `cargo test --locked -p gate-codegen`.
It compiles and runs the Rust emitted for the same routes natively, with
some table prefixes and as a whole-host table, then compares each result with
the reference matcher.
Use `cargo test --locked --workspace` for both Rust crates.

The VM tests use local fixtures. No production certificates, DNS credentials or
identity provider accounts are needed. Nix can reuse successful check outputs
when their inputs are unchanged.

## Reading the benchmark

After the correctness checks, Gitea builds the NixOS test driver and runs it
directly. Each run boots a fresh four-vCPU guest, even on a Nix cache hit.
The JSON in the workflow log contains all three rounds and their medians.
To reproduce it, run the benchmark command above on its own.

| HTTP/2 workload | Requests per round | What it measures |
| --- | ---: | --- |
| `local` | 40,000 | TLS, routing and a local 204 on the secondary listener |
| `proxy` | 2,000 | TLS, prefix stripping and a 128 KiB response from the local HTTP/1.1 backend |

Each workload starts with a 10% warm-up. Two h2load threads use eight
connections with up to four streams each. Access logging is disabled.
Throughput includes client startup and connection setup. The p50, p95 and p99
latencies come from individual request times. Gate CPU time per request and
average cores used come from the service cgroup. Peak cgroup memory covers
the entire run, including startup. RSS measures the Gate process before load,
after each round and after two seconds of idle time.

The client, backend and Gate share the guest. Compare several runs on the
same runner, especially for tail latency. These short runs cannot establish
long-term memory growth or production capacity. CI blocks publication if the
guest fails, Gate restarts during measurement, or protocol, request counts,
statuses or aggregate body sizes differ from expectations. Timing and memory
values are reported without thresholds.

## GitHub Actions

[Gate CI](.github/workflows/ci.yml) runs the same flake checks and benchmark
on pull requests to any branch and pushes to `main`, skipping Markdown-only
changes. Tag pushes and manual runs always run the full suite. It uses an Ubuntu x64
runner with KVM. The job summary shows median results and memory usage.
The benchmark step logs the full JSON report.

Only the compiled Rust dependency closure is cached, keyed by its Nix store
path. Site binaries, VM checks and measurements run fresh. Rerun a successful
job to compare a warm cache with the first build. Check the **Restore Rust
dependencies** step to confirm a cache hit.

## Publishing

[Gitea](https://git.krusllee.com:19443/pllee/gate) is the source of truth.
A push to `main` runs [CI](.gitea/workflows/ci.yml) on the NixOS runner.
After the checks pass, the workflow verifies that the tested commit is still
the tip of Gitea's `main` and fast-forwards [GitHub](https://github.com/peigongdsd/gate)
to that commit. A failed check leaves the mirror untouched. Tags and releases
are published separately.

The publish step uses the repository secret `GATE_MIRROR_KEY`, a write-enabled
deploy key for the GitHub mirror. Keep the runner restricted to trusted pushes.
