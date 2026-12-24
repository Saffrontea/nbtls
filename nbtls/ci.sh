#!/bin/sh
# Run every verification step. FreeBSD-specific parts are skipped elsewhere.
set -eu
cd "$(dirname "$0")"
os=$(uname -s)
step() { printf '\n== %s\n' "$*"; }

step "zig build (library, example)"
zig build --release=safe ${NBTLS_ZIG_ARGS:-}
zig build example --release=safe ${NBTLS_ZIG_ARGS:-}

step "example under ASan + UBSan (edge inputs; NBTLS_CI_NET=1 adds a real GET)"
sh examples/check.sh

step "zig unit tests"
zig build test --release=safe --summary all ${NBTLS_ZIG_ARGS:-}

step "model (spec vs implementation on the scripted OpenSSL)"
(cd model && cargo test --release -q)

step "OpenSSL assumptions"
(cd conformance && cargo test --release -q --test assumptions)
(cd conformance && cargo test --release -q --test pq_assumptions -- --test-threads=1) # A21 sends tiny records

step "boundary suite, level-triggered (poll)"
(cd conformance && NBTLS_DRIVER=poll cargo test --release -q --test boundary)

if [ "$os" = FreeBSD ]; then
  step "boundary suite, edge-triggered (kqueue EV_CLEAR)"
  (cd conformance && NBTLS_DRIVER=kqueue cargo test --release -q --test boundary)
else
  step "skip kqueue run ($os)"
fi
step "oracle (rustls + aws-lc-rs), TCP: groups × certificate keys, HRR, close / truncation"
(cd oracle && cargo test --release -q --test tcp_interop)

step "QUIC part (-Dquic): build, vectors, OpenSSL assumptions, boundary"
zig build -Dquic --release=safe ${NBTLS_ZIG_ARGS:-}
zig build test -Dquic --release=safe --summary all ${NBTLS_ZIG_ARGS:-}
(cd conformance && cargo test --release -q --test quic_assumptions)
(cd conformance && NBTLS_ZIG_ARGS="-Dquic ${NBTLS_ZIG_ARGS:-}" cargo test --release -q --test quic_boundary)

step "oracle, QUIC (-Dquic): interop incl. groups × certificate keys, fuzz on genuine Initials"
(cd oracle && NBTLS_ZIG_ARGS="-Dquic ${NBTLS_ZIG_ARGS:-}" cargo test --release -q --test quic_interop)
(cd oracle && NBTLS_ZIG_ARGS="-Dquic ${NBTLS_ZIG_ARGS:-}" cargo test --release -q --test quic_fuzz)
step "all passed"
