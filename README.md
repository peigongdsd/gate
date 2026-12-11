# Gate TDFA design validation

This is a standalone model for reviewing the design. Its inputs are synthetic patterns and a 17-route fixture containing only route paths, kinds, exclusions and templates. It uses no live service or host configuration.

Run `bash verify.sh` with a recent stable Rust toolchain and Cargo. Dependencies are pinned in Cargo.lock. The script builds in a fresh temporary directory, runs the clean model and expects five deliberately faulty variants to fail with assertions. A successful run prints five “Detected” lines. The script prints the temporary directory containing the fault logs.

The Gate compiler modules come from peigongdsd/gate at 3648aac (GPL-3.0-only). The root module is copied into src/main.rs with the test module replaced by the study entry point. src/study.rs contains the experimental interpreter, symbolic comparison, fixtures and negative controls. The model uses test-only simplifications including a 64-bit route mask, unbounded vectors for most temporary state, a small exploration cap and assertions. It does not contain a production emitter, benchmark or deployment tooling.

See DESIGN.md for the specification. Links to Gate files point to the corresponding baseline revision. The captured validation output is in results.txt.
