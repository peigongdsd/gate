# Single-pass routing with captures

**Proposed design against Gate 0.2.0 · decision pending implementation.**

Gate should compile each host to one selector that returns the same route and the same captures as today's two-step matcher. Keep the existing route DFA as the authority on precedence. At build time, combine it with capture tracking for the groups the winning action could read. At request time, walk the canonical path once, saving offsets as needed.

Plain hosts keep their current generated code. Native branches remain the default. The same tagged machine supports existing table hints. There are no new Nix settings, runtime configuration files or fallback matchers.

## 1. Two paths that decide the design

Consider a proxy that strips an optional version before forwarding a request.

```text
^(/[0-9]+\.[0-9]+\.[0-9]+[.|-]\w+)?(/(doc|downloadas)/.*)
rewritePath = "$2"
```

On `/10.0.0-abc/doc/x`, group 2 starts at byte 11. After the slash following `doc`, the machine has one live offset, 11. The answer for every legal suffix is the same recipe, `11..path.len()`. It can immediately return the slice `/doc/x`. On `/doc/x` the start is zero. Groups 1 and 3 require no output slots.

Now consider a file rule with `(?i)^(/cache/files.*)(/.*)` and template `$1`. On `/cache/files/a/b.json`, the correct range is `0..14`. Returning as soon as the route becomes irrevocable produces `0..12`. We reproduced this error by deliberately weakening the stopping condition in the model.

**A route may be settled while its captures can still change.** Every transformation must preserve both the winner and the capture recipe. This includes early exit, minimization, grouping bytes into classes and switching to a table.

## 2. Observable contract

Let `p` be the canonical path from [request binding](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/proxy/request.rs). Route input is a sequence of printable ASCII bytes in `0x21..=0x7e`. This alphabet deliberately includes some strings the canonicalizer rejects, so it safely covers the actual input. Retain the existing canonicalization rules. Non-ASCII input is percent-encoded before selection. All spans are half-open **byte offsets in this same string**. Preserve the original query outside the selector.

For every valid host and path the following specification defines the answer.

1. Apply the [linear selection rule](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/routing.rs). Ignore each route excluded by a raw prefix of the canonical path. An eligible exact location wins, then the first matching regex in declaration order, then the longest eligible segment prefix. An earlier regex can win even when its match starts later. Preserve original route IDs. A miss returns no route.
2. If the winner is a regex, the reference for each requested group is `Regex::captures(p).get(group)` from the locked Rust regex engine. Use leftmost-first semantics within that one expression. Preserve alternation order, greedy and lazy repetition, unanchored searches, the latest participating iteration and nullable loops. Treat `None` and `Some(i..i)` as distinct. Group zero describes the actual match, which can be shorter than the path.
3. For regex templates, expand references once as [Captures::expand](https://docs.rs/regex/latest/regex/struct.Captures.html#method.expand) does. For other templates, keep dollar signs literal. In both cases replace `{path}` in the resulting text once, as [Gate does today](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/routes.rs). A capture can contribute all or part of this token. Dollar signs inside a captured substring never start a second interpolation.
4. Keep route selection before authorization and rendering after authorization. Pass the same route to access checks, headers and action dispatch. Keep the current file, redirect and rewrite validation, and the single append of the original query for rewrites and redirects. An invalid selector result is an internal error. Never try another route after selection.

This design changes the cost of matching. Canonicalization, validating a rewritten target and copying response text can still read path bytes.

## 3. Compiler boundaries

| Component | Responsibility |
| --- | --- |
| [build.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/build.rs) | Extract one optional template per route in site order. Generate a selector and template array for each host. |
| [gate-codegen](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/gate-codegen/src/lib.rs) | Accept the current rules, table hints and a parallel template slice. Validate equal lengths and preserve route IDs. |
| Proposed `template.rs` | Resolve references to dense slots and compile literal pieces. |
| Existing [automaton.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/gate-codegen/src/automaton.rs) | Produce the same verified minimized route DFA, including exclusions. |
| Proposed `tagged.rs` and `reduce.rs` | Construct the reachable product, compact live offsets, minimize and verify it. |
| [plan.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/gate-codegen/src/plan.rs) and [emit.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/gate-codegen/src/emit.rs) | Preserve history-sensitive splitting. Lower the same checked edges and finishes to native or table code. |
| [routing.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/routing.rs), [request.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/proxy/request.rs), [routes.rs](https://github.com/peigongdsd/gate/blob/3648aace504cb4386b4a5898726e2b652782a319/src/routes.rs) | Carry the selected slices through authorization, then expand the selected action. |

### Compile the template before choosing the matcher

The eligible templates are `ProxyPath::Rewrite`, redirect target and relative file path. Each route has at most one. Keep the original strings in the site model for diagnostics. A compiled template is an ordered list of `Literal(&'static str)` and `Group(slot)` pieces. Repeated references, including aliases by name and number, share one dense slot assigned on first use.

Use [interpolate::string](https://docs.rs/regex-automata/latest/regex_automata/util/interpolate/fn.string.html) at build time. Its name callback resolves through the single-pattern NFA's group metadata. In the append callback, ignore invalid indices, drain the literal accumulated in the destination string, then append the group piece. Flush trailing text after the call. Use `GroupInfo::slots` to map group indices to Thompson slots. Do not infer slots from the number of parentheses.

| Template on a regex with group 1 named `id` | Compiled effect |
| --- | --- |
| `/$id/${1}.js` | Reuse slot 0 twice, followed by the literal suffix |
| `$1a` | One unknown reference, empty output |
| `${1}a` | Group 1, then literal `a` |
| `$$1` | Literal `$1`, no tracker |
| `$0` | Track both boundaries of the whole match |
| `$missing` | Empty output, no tracker |

Distinguish an empty compiled replacement from an absent replacement. If no template on a host references a valid capture, generate the existing route-only DFA, even if some replacements contain escapes.

### Use an ordered graph for submatches

The current route NFA discards capture boundaries, sorts active nodes and ignores greediness. Its minimized states cannot reconstruct the winning capture history. Leave it intact. For each reachable capture-using route, compile a separate ordered Thompson NFA with the locked `regex-automata` 0.4.19. Use its public [state descriptions](https://docs.rs/regex-automata/latest/regex_automata/nfa/thompson/enum.State.html) to preserve alternation, repetition and capture order. Separate graphs prevent an accept in one pattern from suppressing another pattern.

Add the existing locked crate as a direct dependency of the build-side generator. Select `std`, `syntax`, `nfa-thompson` and `unicode` with defaults disabled. Check feature parity in the isolated build dependency graph. Keep Rust regex syntax and the current Gate restrictions, including rejection of unsupported look assertions. Validate every regex at build time, even if its template has no references. Move the direct daemon dependency on `regex` to test/build use after parity. Other crates can still depend on it transitively.

## 4. Tagged determinization

A TDFA stores control in finite states and values in offset registers. The compiler tracks symbolic register names. Runtime offsets never enter a state key.

```rust
enum Source { Here, Reg(u32) }
enum Tag { Unset, Value(Source) }
enum Output { Missing, Span(Source, Source) }
struct Edge { next: StateId, transfer: ProgramId }
struct Finish { route: RouteId, outputs: OutputId }
struct Row {
    arity: u32,
    next: [Edge; 128],
    finish: Option<Finish>,
}
```

A transfer is a vector of sources indexed by **destination** register. On the edge consuming byte `p[i]`, `Here` means `i`, before advancing the cursor. In a finish, `Here` means `p.len()`, including at early return. An unset tag has no runtime register. The finish describes each output in the template's dense slot order. Both endpoints must be set together or absent together.

### Reachability and initial state

For each route-DFA state `q`, compute the least fixed point

```text
Live(q) = tracked(winner_at_eof(q)) ∪ ⋃ Live(next(q, b))
```

Use a reverse worklist with dense indices for tracked routes, deduplicated predecessor edges and bounded bitsets. A route absent from this set can never win on any continuation. Along an edge the set can only shrink. A route that might become the winner later must already have tracked its earlier input.

The initial product key is the route start state, a true start flag and, in ascending route ID order, one thread at each live pattern's unanchored NFA entry with all requested tags unset. Each thread is a program counter plus its own tag vector. Start with zero registers. Retain ordered lists, including the position of any saved match.

### One compile-time step

For each reachable product state and byte, look up the next route state and drop only trackers absent from its live set. Evaluate the following operation independently for each remaining tracker. Use an explicit stack, separate visited marks per tracker and boundary, and branch-local tag values.

```text
advance(ordered_threads, byte_or_eof, at_start):
    pending = stack with the first thread on top
    next = []
    seen = {}
    while pending has a thread (pc, tags):
        skip if pc already visited here
        mark pc visited
        split       → push alternatives in reverse preference order
        assertion   → follow if true at this boundary
        tag write   → follow with that endpoint set to Here if requested
        byte edge   → on a matching byte, append its successor and tags to next
        accept      → append this accepting thread to next and stop this tracker
        fail        → drop this thread
    return next
```

On a real byte, the saved accept sits behind every successful higher-priority continuation. It carries the offsets it had when accepted. Later visits to that accepting program counter execute no capture writes. If a preferred continuation succeeds, it supersedes the saved match. If it dies, the earlier match survives. Lower-priority alternatives and later starts cannot improve it. Use the unanchored entry's own restart paths exactly once. There is no extra restart in this algorithm.

For EOF, evaluate a separate closure on the **current** threads of the route chosen by the route DFA's current EOF answer. No byte edge can succeed. Start and end may both hold on empty input. Treat multiline and CRLF anchors as ordinary start/end on the canonical alphabet. Missing an accept for a winning tracked route is a compile error. Do not feed an invented sentinel byte to the automaton.

### Normalize the destination

Scan surviving trackers in fixed route, thread and tag order. Assign each distinct nonempty source its first dense destination number, reusing the number across threads and routes. Record the source vector as the edge's parallel transfer. Replace sources in destination tags by these numbers. Intern the key consisting of the new route state, false start flag and ordered normalized tracker lists. No `Here` remains in an interned key.

For example, `[Reg(1), Here, Reg(1), Unset, Reg(0)]` becomes `[0, 1, 0, Unset, 2]` with transfer `[Reg(1), Here, Reg(0)]`. Every source reads the old bank. Writing register 0 before reading its old value for register 2 would corrupt the answer.

### Why this preserves the match

At boundary `i`, substitute register contents into every retained thread. The resulting ordered lists must describe the same pending choices and saved match as a leftmost-first Thompson search on the first `i` bytes. The initial state satisfies this directly. The step above preserves it for four reasons.

- At a fixed boundary, two visits to the same program counter have identical futures. Captures affect output only. Keeping the first visit preserves the preferred history and terminates nullable cycles. This relies on the absence of backreferences and capture-dependent conditionals.
- The saved accept retains exactly the candidate a leftmost-first search would return if all higher-priority work failed. Never reset an entire subgroup on a loop. Follow the graph's individual writes.
- A discarded route has no winning continuation. Renaming the remaining symbolic values and copying them simultaneously preserves their values.
- The route coordinate always takes the original DFA edge. EOF therefore selects the original winner, and its ordered closure supplies the required submatches.

This is an induction argument for the model. It depends on correct Thompson lowering and output interpolation. Differential tests against the locked engine cover those interfaces.

## 5. Reduction and emission

Run these passes in order. Reject malformed input to a pass before emitting code.

| Pass | Required invariant |
| --- | --- |
| Projection | Start at the original route start. Each reachable pair agrees on its EOF route, and each byte preserves the relation. |
| Liveness | Seed each row with registers read by its finish. For each edge, add every source register needed by a live destination. Iterate backwards to a fixed point. |
| Compaction | Number live registers in ascending old order per row. Project each transfer onto live destinations, then rename reads with the source row's map. Verify each retained assignment and finish against the old graph. |
| Minimization | Refine by register count, finish including all output operands, and the vector of `(transfer, successor class)`. Use structural equality, with stable numbering from the initial state. |
| Partition | Pair each reduced row with prefix-trie progress as today. Change only destinations. Verify that projecting away trie progress preserves all registers, finishes, operations and destinations. |
| Lowering | Decode emitted table cells and branch groups back to graph edges. Compare all byte classes and EOF answers. |

Before emitting, check every register read against source arity, transfer length against destination arity, and every output count against its template. Use an empty write program for identity, including dropping a trailing dead register. An identity **self-loop** must preserve every live slot of the same state.

### Early return

A sufficient condition is that every possible remaining printable byte returns to the same state with an identity transfer on its live registers. Any suffix then leaves the entire live bank unchanged. Evaluate this state's finish with the original path length. If the condition fails, continue scanning. In particular, a self-loop with a write is meaningful even if the route is fixed.

The 128-column graph can retain synthetic control-byte columns, as in the model. The early-return proof uses only printable bytes. Make that precondition explicit at the entry point. Carry a private canonical-path wrapper from the canonicalizer, with a checked constructor for tests. This also removes the need for a separate whole-path ASCII scan before dispatch. Keep byte offsets absolute through all handoffs.

### Native and table backends

**Native.** Group bytes by both destination and transfer. Keep the current straight-line expansion and share loop entries. For each nonidentity parallel copy, read all changed right-hand sides into fresh temporaries, then commit the writes. Inline the result for terminal destinations only after applying the incoming transfer.

**Table.** Intern identical transfer vectors and EOF recipes. A row has a finish ID and a cell per byte class. Each cell holds a destination row and transfer ID, initially two checked `u32` indices. Merge columns only when both fields agree for every row. A shared bank of host-sized scratch registers suffices. For a nonidentity program, read all its sources into a temporary bank, then copy the affected destination prefix. No heap storage or regex engine is needed to step. Retain the current compact table format for plain hosts.

**Boundary.** On entry to the table, perform the crossing edge once in native code, then pass the full path, absolute next index, reached row and live registers. The table never returns to native matching. With hint `/ap`, EOF at `/ap` uses the current finish. The slash in `/ap/x` consumes the crossing edge. `/api/x` stays native. With hint `/`, start in the table at zero. An early return before a handoff is allowed only when its suffix independence has been proved.

## 6. Runtime interface

Keep the current selector signature for hosts without captures. Generate a separate tagged function only where needed. A host descriptor pairs the selector with its route-indexed template plans.

```rust
enum Selector {
    Plain(fn(&[u8]) -> Option<RouteId>),
    Tagged(for<'p> fn(&'p str) -> Result<Option<Selection<'p>>, InvalidSpan>),
}

struct Selection<'p> {
    route: RouteId,
    captures: Captures<'p>,
}

enum Captures<'p> {
    None,
    One(Option<&'p str>),
    Two([Option<&'p str>; 2]),
    Many(Box<[Option<&'p str>]>),
}
```

The private selector wrapper accepts the canonical path. A plain result becomes a selection with no captures. A tagged finish resolves each present span through `path.get(start..end)`, mapping an invalid range to `InvalidSpan`. Distinguish a missing group from an invalid slot index. A nonparticipating optional group is `None`, an empty participating one is `Some("")`. The winning template determines how many slots are returned. The first two slots require no heap allocation. For more, allocate the exact output length once.

Only the winning slices survive the authorization await. They borrow the same request-owned path already kept alive by `BoundRequest`. No register bank, thread list or per-host maximum array goes into an async request. Keep the matched route and its template together to prevent mixing a route ID from one host with another host's spans.

Dispatch expands the static plan only after authorization. Keep the same redirection, file and proxy helpers for the final action. Preserve the configured-site test that validates all patterns, even unused ones. Remove `RouteTable.captures`, `uses_captures`, startup regex compilation and the second match together when the rollout checks pass.

## 7. Resource bounds and cost

For a request consuming `m` bytes, the selector takes at most `m` byte transitions and one finish. Its work is proportional to consumed bytes plus register writes plus output slots. The per-transition bound is host-specific. Compiler state growth can still be exponential, even with very few groups in the final output.

Compile hosts independently and release intermediate graphs after each host. Use checked arithmetic and charge each budget before growing the relevant collection. The following are **proposed initial limits** for testing, not measured compatibility guarantees.

| Resource | Proposed limit per host unless stated |
| --- | --- |
| Existing route compiler | Preserve all current limits, including 4,096 routes, 65,536 DFA states, 4 MiB native source and 4,194,304 table cells |
| Ordered Thompson graphs | 10 MiB per expression, 64 MiB cumulative retained NFA storage |
| Reachable tagged rows | 65,536 before reduction, at most three times this after partition |
| Tagged construction | 200 million charged operations, counting thread visits, copied operands, normalization and processed transition cells |
| Tagged compiler storage | 256 MiB additional accounted payload, including live sets, interning keys, edges, programs, reduction scratch and temporary frontiers |
| Live registers after compaction | 256, at most 4 KiB for two banks of offsets on a 64-bit host |
| Distinct referenced groups | 256 per action, with separate checks on emitted template and finish sizes |
| Tagged table and program storage | 32 MiB combined, including class maps, transfers, finishes and row indices |

Use worklists for reachability and liveness, and bound refinement work as for the current minimizer. Storage accounting limits payload, not total process RSS. Measure peak memory on the configured site and large synthetic fixtures before accepting these defaults. A new limit can reject a previously valid configuration. Report the host, phase, measured demand, bound and relevant patterns. Suggest table prefixes only for native source overflow. Never silently select a different route, omit captures or invoke a second matcher.

## 8. Evidence and remaining checks

### What the design experiment established

The standalone study copies the Gate 0.2.0 route compiler, models tagged transitions in Rust and checks a reduced graph. The Office fixture contains four prefixes, thirteen patterns and one exclusion. Eleven templates use captures and require at most two distinct groups each.

| Measurement | Office | Synthetic |
| --- | ---: | ---: |
| Host configurations | 1 | 129 |
| Path cases | 966 | 143,706 |
| Winner uses tracked groups | 376 | 55,805 |
| Span comparisons | 657 | 145,580 |
| Absent groups | 0 | 20,091 |
| Participating empty groups | 0 | 53,424 |
| Handoffs in the partition model | 202 | 16,641 |
| Symbolic state pairs checked across all trackers | 639 | 1,273 |
| Disagreements | 0 | 0 |

The Office machine went from 210 plain states to 216 reachable tagged states and 212 reduced states, with three live registers at peak. The synthetic suite included 124 single-pattern machines and five overlapping route sets. Each saw 1,114 inputs, including every string starting with a slash followed by zero through six bytes from `a`, `b`, `/`. A separate 10,368 replacement comparisons exercised named and numerical aliases, escapes, invalid groups, greedy reference parsing, malformed braces, Unicode text and literal dollars in captures.

The route oracle evaluates the rules linearly. For the winning regex the concrete oracle checks range and participation with the locked Rust engine. The partition experiment lifts the reduced graph through Gate's existing splitter, groups columns by destination and transfer, and checks each lifted edge. It verifies the model of the handoff. No generated tagged Rust or deployed proxy was tested.

### A finite check for arbitrarily long inputs

For each tracked rule, independently explore pairs of the reduced graph and a reference ordered Thompson interpreter. The reference uses an anchored start at each eligible boundary and a separate saved match. The compiler uses the NFA's unanchored entry and a persistent accepting thread. Both consume the same ordered Thompson graph.

1. Discard states from which that rule cannot win. For each remaining pair, compare all requested endpoints at EOF whenever the rule wins.
2. Explore every printable byte. Represent the current boundary by a fresh symbol shared by both machines. Preserve the distinguished unset value.
3. Rename all surviving offsets **jointly** in the two machines by first occurrence. Retain the start flag, control states, thread order, saved match and the resulting equality pattern. Stop exploring a pair already visited.

This quotient is finite. Neither machine compares or performs arithmetic on stored offsets. They can only copy them, save the unique current position or output them. Joint renaming therefore preserves future decisions and all equality checks. This covers unbounded lengths for the graphs checked, conditional on their shared Thompson semantics. It is independent of the finite example corpus. It does not prove the library's regex lowering, Gate's route precedence implementation or the forthcoming machine code. Keep this more expensive check on bounded CI fixtures and fail explicitly if its exploration budget is exhausted.

### Negative controls

All five deliberate faults were detected. These should become permanent regression tests.

| Fault | What catches it |
| --- | --- |
| Return the start register for both ends of group 2 | Symbolic finish comparison |
| Overwrite group 2's start while looping over a suffix | Symbolic comparison after a transition |
| Lose a live offset at the native-to-table boundary | Partition edge comparison |
| Run dependent copies sequentially | Register comparison, producing `[4,6,6]` instead of `[4,6,5]` |
| Return on a stable route despite tag writes | Greedy file example in section 1 |

### Implementation gates

1. **Contract and fixtures.** Add the oracle and template compiler first. Test unmatched versus empty, repeated optional groups, greedy and lazy alternatives, unanchored starts, `$0`, saved matches surviving failed continuations, literal escapes, queries and exclusion precedence. Keep the baseline daemon running.
2. **Compiler.** Check route projection, raw and reduced TDFA interpreters, liveness remapping, symbolic equivalence on bounded fixtures and deterministic output. Exercise each resource limit at and just beyond its boundary.
3. **Both backends.** Compile and execute native, all-table and mixed Rust from identical fixtures. Compare route ID, exact spans, rendered output and error outcomes to the oracle. Include EOF on a handoff boundary, a group spanning it and transfers with dependency cycles. Test generated selectors in configured Nix packages.
4. **Integration.** Run the existing NixOS VMs. Compare actual upstream targets, redirect locations, file paths and denial responses, including query preservation and captures that render empty. Ensure the daemon has no direct call to a capture matcher.
5. **Performance.** Compare release builds on identical inputs against selection plus the current capture pass. Consume results. Measure plain hosts, mixed-host misses, early suffixes, greedy late boundaries, unanchored matches and table handoffs. Report latency distributions, allocations, request future size, generated bytes, binary size, wall-clock build time and peak compiler memory. Require unchanged plain selector generation, zero matching scratch allocations and no unexplained regression before switching. Treat state count as a size observation only.
6. **Cutover.** Change dispatch and remove the second matcher in one commit after agreement on correctness and cost. Keep the independent reference engine in tests. Revert that commit if necessary. No public switch or permanent dual execution path.

The algorithms draw on [tagged deterministic automata with lookahead](https://arxiv.org/abs/1907.08837). The compatibility target is Rust's [leftmost-first search](https://docs.rs/regex-automata/latest/regex_automata/nfa/thompson/pikevm/struct.PikeVM.html) within each winning expression.
