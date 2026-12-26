#!/bin/sh
# Static checks: zig fmt, rustfmt, clippy (which includes cargo check).
# Warnings are errors. The tests are nbtls/ci.sh, and cargo test in nbtls-rs and nbtls-quinn.
set -eu
cd "$(dirname "$0")"
step() { printf '\n== %s\n' "$*"; }

step "zig fmt"
"${ZIG:-zig}" fmt --check nbtls/build.zig nbtls/src

# the QUIC tests of conformance and oracle too
export NBTLS_ZIG_ARGS="-Dquic ${NBTLS_ZIG_ARGS:-}"
for c in nbtls/model nbtls/conformance nbtls/oracle nbtls-rs nbtls-quinn; do
	step "rustfmt, clippy $c"
	(cd $c && cargo fmt --all --check && cargo clippy -q --all-targets --all-features -- -D warnings)
done
step "all passed"
