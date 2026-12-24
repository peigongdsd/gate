---
title: Formal verification
description: How Gate formally verifies its TDFA routing compiler, algebraic OIDC policy engine, and daemon runtime guards in Lean 4 and Aeneas, and where the trust boundary lies.
---

Reverse proxies sit at the security perimeter of every service behind them, and
their most serious bugs cluster in the same four places:

- **Path-normalization desyncs** where a proxy matches one interpretation of a
  URL path and forwards another.
- **Routing precedence inversions** where an overlapping prefix, exclusion, or
  regex pattern steals traffic from a stricter rule.
- **Capture-range bugs** where a rewrite template reads an out-of-bounds or
  stale byte slice from a regex match.
- **Access-policy miscompilation** where a claim check reads the wrong slot,
  evaluates in the wrong order, or falls back to a public route after a denial.

Because Gate compiles your NixOS configuration into host-specific Rust at build
time, the entire decision core—path canonicalization, route selection, capture
bounds, and algebraic OIDC policy evaluation—is pure, finite, and self-contained.
Instead of relying solely on test suites, Gate extracts its production Rust
compiler and daemon guards directly into **Lean 4** via **Aeneas** and proves
them against an independent specification.

For example, suppose `/reports` is public and `^/reports/([0-9]+)$` requires the
`finance` policy. On `/reports/42?format=csv`, the pattern wins with capture
group 1 spanning bytes `[9, 11)` (`42`). If `finance` denies access, Gate stops
there—the public `/reports` prefix can only win if an exclusion eliminates the
pattern *before* route selection, never as a fallback after a denial.
[The executable examples](https://github.com/peigongdsd/gate/blob/main/verification/Examples.lean)
check both cases directly against the decision specification.

## Proof architecture at a glance

Gate's proof suite under
[`verification/`](https://github.com/peigongdsd/gate/tree/main/verification)
follows a 4-tier architecture culminating in a strictly acyclic **7-layer Aeneas
proof suite** (**164 Lean modules**, **473 audited theorems**). Every theorem is
checked under `-DwarningAsError=true` with zero `sorry`, `axiom`, `admit`, or
`opaque` escape hatches, using only Lean's three standard axioms (`propext`,
`Quot.sound`, `Classical.choice`).

```text wrap=false
NixOS config ──► nix/render.nix ──► site.rs
                                       │
                   ┌───────────────────┴───────────────────┐
                   ▼                                       ▼
             gate-codegen                            SiteText.lean
                   │                                 (reads tables
                   ├──► Aeneas kernels &             back to spec)
                   │    slice validators                   │
                   ▼                                       │
      selectors.rs / policies.rs                           │
                   │                                       │
                   ├──► UTF-8 readers                      │
                   │    (Parse, PlainText, TagText)        │
                   ▼                                       │
              gate daemon                                  │
                   │                                       │
                   ├──► Aeneas runtime                     │
                   │    (canon_bytes, bounds::*, Snapshot) │
                   ▼                                       ▼
          Tier-0 Decision Spec (Spec/*.lean) & TDFA / IAP Proofs
```

- **Tier 0 (`verification/Spec/`, `verification/Proof/`):** Frozen, human-readable
  specification of path canonicalization, route precedence, regex/capture
  semantics, and algebraic policy evaluation.
- **Tier 1 (`verification/Contract/`):** Compiler contracts, fixed-format UTF-8
  readers for generated Rust (`site.rs`, `policies.rs`, `selectors.rs`), and
  framework composition theorems.
- **Tier 2 (`verification/TDFA/`):** Independent symbolic theory of tagged
  deterministic finite automata, register liveness, and move lowering.
- **Tier 3 (`verification/aeneas/`):** Production Rust from `gate-codegen/` and
  `src/` extracted through Charon and Aeneas and proved sound against Tiers 0–2.

## What is formally proved

### Algebraic IAP (end-to-end)

The [IAP verification suite](https://github.com/peigongdsd/gate/tree/main/verification/aeneas/IAP)
extracts production Rust from both the build-time policy compiler and the
serving binary:

- **Single-pass resolver and typed emitter:** `gate-codegen/src/policy/resolve.rs`
  and `emitter.rs` are extracted through Aeneas and proved against the
  independent named Lean specification (`Contract.generate`).
- **UTF-8 policy reader and short-circuit traces:** Lean parses the emitted
  `policies.rs` back from UTF-8 (`Contract/Parse.lean`) and proves that both the
  Boolean decision and the exact sequence of claim reads match the spec (for
  example, once an `any` branch succeeds, later branches read zero claims).
- **Daemon claim reader:** `src/policy.rs::Snapshot` is extracted and connected
  to the parsed policy evaluator (`IAP/Runtime.lean`) across all representable
  policy IDs, provider IDs, and claim snapshots.

### TDFA and plain routing

The [Aeneas routing proofs](https://github.com/peigongdsd/gate/blob/main/verification/aeneas/README.md)
and [symbolic TDFA theory](https://github.com/peigongdsd/gate/blob/main/verification/TDFA/README.md)
verify every algorithmic kernel, IR, validator, and emitter in `gate-codegen`:

- **Single-source `site.rs` metadata:** `nix/render.nix` emits fixed-format
  `ROUTE_POLICIES`, `POLICY_PROVIDERS`, and `PROVIDER_SCHEMAS` constants
  referenced directly by `SITE`, decoded by `Contract/SiteText.lean` and
  differentially checked across real sites by `Contract/SiteCheck.lean`.
- **Unified regex IR and template interpolation:** `$`-template parsing
  (`interpolate.rs` → `Shared/TemplateProof.lean`) and the unified `CoreExpr` →
  7-instruction bytecode compiler (`regex_ir.rs` → `Frontend/LoweringProof.lean`,
  1-to-1 with `Spec.Regex.Inst`) are extracted directly with zero external
  definitions, discharging `ReadPattern` in `Producer.FullLocal`.
- **Automaton kernels and compile-time translation validation:** Thompson NFA
  construction, anchored ε-closure, priority scanning, pruning, subset DFA
  construction, reverse liveness, TDFA walk, register reuse, and move lowering
  are verified directly. Imperative `HashMap`/`BTreeMap` host builders and
  optimizers are checked fail-closed at compile time (zero runtime cost) by
  extracted slice validators (`moves::graph::check`, `check_projection`,
  `simulation::check`, plus 12 driver validators in `Frontend/DriverCheckProof.lean`
  and `Tagged/HostCheckProof.lean`).
- **Emitters and finite register bounds:** Plain and tagged Rust emitters (native
  branches, packed transition tables, and mixed handoffs) are paired with UTF-8
  source readers (`ModuleText`, `PlainText`, `TagText`) and word-width bounds
  (`FiniteProof`).

### Daemon call-site and runtime guards

- **Path canonicalization:** `src/routing/path.rs::canon_bytes` is extracted
  directly through Aeneas and proved both sound and complete against Tier-0
  `Spec.Path.canon` (`Shared/PathProof.lean`), guaranteeing canonical printable
  ASCII on every accepted path and identical rejection on malformed paths.
- **Runtime bounds guards:** `src/routing/bounds.rs` (`check_spans`,
  `check_route_id`, `check_group_slot`) is extracted and proved exact iff
  (`Shared/BoundsProof.lean`), wired fail-closed into `RouteTable::select` and
  `Captures::new`, alongside a compile-time `SITE.hosts.len() == SELECTORS.len()`
  assertion and `build.rs` index validation.
- **End-to-end daemon composition:** `Compose/DaemonBoundary.lean` joins
  `path::canon_bytes`, `bounds::*`, `Snapshot`, `SiteText.read`, and
  `MachineRequest.fullRequests` into a single request-pipeline theorem.
- **Upstream request transformation:** `src/proxy/transform.rs` (header
  ownership classification, credential/header-value/prefix validation, RFC 3986
  percent-encoding, ordered-field query retention, and 16 KiB bounded target
  assembly) is extracted via Aeneas and proved equivalent to Tier-0
  `Spec/Transform.lean` (`Shared/TransformProof.lean`). `Proof/Transform.lean`,
  `Contract/TransformText.lean`, and `Compose/TransformBoundary.lean` prove
  query/header confinement, unique assignment, idempotence, two-stage failover
  retry equivalence (including non-idempotent path rewrites), pool-scoped
  credential isolation, `ROUTE_REWRITES` round-tripping, and non-interference
  with routing and authorization.
- **Typed request variable boundary:** `ROUTE_REWRITES` rows may contain
  symbolic literal/variable segments and credentials for typed request
  variables. `Contract/TransformText.lean` reads that grammar symbolically and
  `resolveSymbolicProxyRoute` supplies public snapshot values to obtain the
  existing concrete `ProxyRouteSpec`, preserving pool, path action, query
  selection and assignment order, packed keys, header ownership, and
  credential IDs. The runtime adapter that observes original request metadata,
  resolves only referenced slots once after authorization, percent-encodes
  query values once, validates complete header values, enforces the 16 KiB
  target and 32 KiB dynamic-header limits, rejects missing metadata, and binds
  the result to that plan is trusted and tested. A universal refinement proof
  from symbolic declarations through the resolver remains future work; once
  the concrete plan is supplied, the transformer guarantees above apply
  unchanged.

## Verification targets at a glance

Gate verifies its compiler and runtime core universally in CI and opt-in proof
targets, so ordinary NixOS builds (`system.build.gate`) carry no Lean
dependency:

| Check | Scope |
| --- | --- |
| Configured package tests | Run automatically during every NixOS build; compare generated selectors and capture expansion against linear and `regex` oracles. |
| `spec` (CI) | Elaborate Tier-0 decision specs and proofs, audit axioms, and replay with `leanchecker`. |
| `policy` & `policy-proof` (CI) | Run generated Rust policies on Nix-rendered fixtures against independent evaluators and verify byte-for-byte agreement with Lean (plus mutation rejections). |
| `decision-contract` (opt-in) | Check Tier-1 contracts (`Compiler`, `Framework`, `SiteText`, `Template`, `Pattern`, `Predicate`) and live `SiteCheck`. |
| `tdfa-theory` (opt-in) | Elaborate all 23 universal Tier-2 TDFA theory modules, audit axioms, and replay with `leanchecker`. |
| [`emitter.sh`](https://github.com/peigongdsd/gate/blob/main/verification/aeneas/emitter.sh) (opt-in) | Extract production Rust via Charon + Aeneas and replay all 164 proof modules and 473 audited theorems across the 7-layer DAG. |

## Remaining external gaps and trust boundary

The top-level compiled-program theorem (`DaemonBoundary.compiled_program` /
`Producer.fullUniversal`) makes the remaining boundaries explicit rather than
hiding them:

### Three open external / glue premises

1. **Imperative `compile_host` sequencing (`Producer.FullLocal.host`):** Every
   algorithmic kernel, emitter, and stage-output validator is verified, while
   the imperative Rust driver that sequences those stages and maintains the
   subset-interning `HashMap` is not yet extracted as one monolithic Lean
   function.
2. **Regex AST frontend (`gate-codegen/src/hir.rs` / `Pattern.Frontend`):**
   Lowering `regex_syntax::hir::Hir` to `CoreExpr` relies on the external
   `regex-syntax` parser crate; it is differentially tested against `regex` and
   abstracted in Lean as `Pattern.Frontend`.
3. **Nix module evaluation (`exports → NixValid`):** Reading generated `site.rs`
   back into decision tables is verified (`Contract/SiteText.lean`), while
   proving that Nix's own evaluator produces `NixValid` for arbitrary user
   configurations is outside Lean.

### Irreducible Trusted Computing Base (TCB)

- `rustc` and LLVM (explicitly abstracted as `FilesProof.Implements`), the Nix
  evaluator, Linux kernel (`openat2`, `SO_BINDTODEVICE`, systemd), and CPU/hardware.
- Charon + Aeneas translator fidelity and the 5 small stdlib external models in
  `verification/aeneas/{Generator,Router,Reader,Walk}/`.
- Components outside `Spec.Dispatch.decidePath`: Pingora, Quinn/`h3`, `rustls`,
  `reqwest`, `openidconnect`, `redb`, `tokio`, OIDC IdP honesty, TLS/JWT
  cryptography, and post-selection HTTP response rendering.

## Reproducing the proofs

See [`verification/ARCHITECTURE.md`](https://github.com/peigongdsd/gate/blob/main/verification/ARCHITECTURE.md)
and [`verification/README.md`](https://github.com/peigongdsd/gate/blob/main/verification/README.md)
for the complete Verified-vs-TCB audit table, module map, and clean-room
reproduction commands, or [Testing](/gate/contributing/testing/) to run
individual Nix checks.
