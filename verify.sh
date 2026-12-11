#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$(mktemp -d)"
echo "Build output $CARGO_TARGET_DIR"
cargo build --locked
bin="$CARGO_TARGET_DIR/debug/gate-tdfa-validation"
unset TDFA_FAULT
"$bin"
for fault in finish transfer handoff sequential early; do
  log="$CARGO_TARGET_DIR/$fault.log"
  if TDFA_FAULT="$fault" "$bin" >"$log" 2>&1; then
    echo "Undetected fault $fault" >&2
    exit 1
  fi
  grep -q 'assertion .* failed' "$log"
  echo "Detected $fault"
done
