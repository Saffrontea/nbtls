#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Build examples/https_get.c with ASan + UBSan and run it on edge inputs.
# Offline by default; NBTLS_CI_NET=1 also does a real HTTPS GET.
# Needs zig-out/lib/libnbtls.a (zig build). OpenSSL outside the default paths:
# OPENSSL_INCLUDE_DIR / OPENSSL_LIB_DIR.
set -eu
cd "$(dirname "$0")/.."
out=${TMPDIR:-/tmp}/nbtls-example-check.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-cc}
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g"
INC=${OPENSSL_INCLUDE_DIR:+-I$OPENSSL_INCLUDE_DIR}
LIB=${OPENSSL_LIB_DIR:+-L$OPENSSL_LIB_DIR}
# any sanitizer report exits 99 (combined runtimes may take either setting)
export ASAN_OPTIONS=exitcode=99:detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=99
fail() { echo "FAIL: $*"; exit 1; }

# 0. the sanitizers are live (a check that cannot fail proves nothing)
# (through a pointer, so that UBSan's array-bounds check does not fire first)
printf '#include <string.h>\nint main(int c, char **v) { char b[8], *p = b; (void)v; memset(b, 0, 8); return p[c + 8]; }\n' > "$out/oob.c"
$CC $SAN "$out/oob.c" -o "$out/oob"
set +e; "$out/oob" 2>"$out/oob.err"; rc=$?; set -e
[ "$rc" = 99 ] && grep -q "ERROR: AddressSanitizer" "$out/oob.err" || fail "ASan did not catch a stack out-of-bounds read (rc=$rc)"
echo "ok   sanitizers catch a planted out-of-bounds read"

$CC -std=c11 -Wall -Wextra -Werror $SAN -Iinclude $INC examples/https_get.c zig-out/lib/libnbtls.a $LIB -lssl -lcrypto \
  -o "$out/https_get"

# run <name> <expected rc> <expected stderr substring> <host>
run() {
  set +e; "$out/https_get" "$4" >"$out/stdout" 2>"$out/stderr"; rc=$?; set -e
  [ "$rc" != 99 ] || { cat "$out/stderr"; fail "$1: sanitizer report"; }
  [ "$rc" = "$2" ] || { cat "$out/stderr"; fail "$1: rc=$rc, want $2"; }
  grep -q -- "$3" "$out/stderr" "$out/stdout" || { cat "$out/stderr"; fail "$1: no '$3'"; }
  echo "ok   $1"
}
long() { printf "%${1}s" | tr ' ' a; }
# request = 45 bytes of fixed text + host, into char req[512] (511 + NUL)
run "host of 466 (request exactly fills req): accepted" 1 "connect" "$(long 466)"
run "host of 467 (one byte over): rejected"              1 "host name too long" "$(long 467)"
run "host of 4096: rejected"                             1 "host name too long" "$(long 4096)"
run "empty host: fails cleanly"                          1 "connect" ""
if [ "${NBTLS_CI_NET:-0}" = 1 ]; then
  run "www.freebsd.org: HTTPS GET" 0 "HTTP/1.1 200" www.freebsd.org
fi
