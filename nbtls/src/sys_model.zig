// SPDX-License-Identifier: BSD-2-Clause
//! Scripted OpenSSL double implementing abi/nbtls_sys.h, for model tests.
//! nbtls.zig is linked against this instead of abi/nbtls_sys.c (libzt_model.a).
//!
//! Tests push the outcome of each upcoming OpenSSL I/O call (`nbtls_model_push`), run
//! nbtls, then inspect counters. State is thread-local so test threads do not
//! interfere. An I/O call with nothing scripted counts as `unexpected`.

const std = @import("std");

// Symbolic values only: nbtls must never depend on the numbers.
export const NBTLS_SYS_SSL_ERROR_NONE: c_int = 0;
export const NBTLS_SYS_SSL_ERROR_SSL: c_int = 101;
export const NBTLS_SYS_SSL_ERROR_WANT_READ: c_int = 102;
export const NBTLS_SYS_SSL_ERROR_WANT_WRITE: c_int = 103;
export const NBTLS_SYS_SSL_ERROR_SYSCALL: c_int = 105;
export const NBTLS_SYS_SSL_ERROR_ZERO_RETURN: c_int = 106;
export const NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING: c_int = 294;
export const NBTLS_SYS_EAGAIN: c_int = 35;
export const NBTLS_SYS_EWOULDBLOCK: c_int = 35;
export const NBTLS_SYS_EINTR: c_int = 4;
export const NBTLS_SYS_ECONNRESET: c_int = 54;
export const NBTLS_SYS_EPIPE: c_int = 32;
export const NBTLS_SYS_ENOBUFS: c_int = 55;
export const NBTLS_SYS_ENOMEM: c_int = 12;
export const NBTLS_SYS_SSL3_RT_HANDSHAKE: c_int = 22;
export const NBTLS_SYS_SSL3_MT_SERVER_HELLO: c_int = 2;
export const NBTLS_SYS_TLS_ST_CW_CERT: c_int = 214;
export const NBTLS_SYS_TLS_ST_CW_COMP_CERT: c_int = 215;
export const NBTLS_SYS_TLS_ST_CW_CERT_VRFY: c_int = 217;
export const NBTLS_SYS_TLS_ST_CW_FINISHED: c_int = 220;
/// G1: symbolic, as everything here (the real NIDs are 1034 etc.; A22)
export const NBTLS_SYS_TLSEXT_NID_UNKNOWN: c_int = 0x100_0000;
export const NBTLS_SYS_NID_X25519: c_int = 9000;
export const NBTLS_SYS_NID_X448: c_int = 9001;
export const NBTLS_SYS_NID_X9_62_prime256v1: c_int = 9002;
export const NBTLS_SYS_NID_secp384r1: c_int = 9003;
export const NBTLS_SYS_NID_secp521r1: c_int = 9004;
export const NBTLS_SYS_NID_ffdhe2048: c_int = 9005;
export const NBTLS_SYS_NID_ffdhe3072: c_int = 9006;
export const NBTLS_SYS_NID_ffdhe4096: c_int = 9007;
export const NBTLS_SYS_NID_ffdhe6144: c_int = 9008;
export const NBTLS_SYS_NID_ffdhe8192: c_int = 9009;
export const NBTLS_SYS_NID_brainpoolP256r1: c_int = 9010;
export const NBTLS_SYS_NID_brainpoolP384r1: c_int = 9011;
export const NBTLS_SYS_NID_brainpoolP512r1: c_int = 9012;
export const NBTLS_SYS_NID_brainpoolP256r1tls13: c_int = 9013;
export const NBTLS_SYS_NID_brainpoolP384r1tls13: c_int = 9014;
export const NBTLS_SYS_NID_brainpoolP512r1tls13: c_int = 9015;

pub const Kind = enum(c_int) { handshake = 0, read = 1, write = 2, shutdown = 3 };
const n_kinds = 4;

const Step = extern struct {
    ret: c_int,
    n: usize,
    ssl_error: c_int,
    errno_v: c_int,
    err: c_ulong, // queued error code (0 = queue empty)
    reason: c_int,
};

const cap = 64;
threadlocal var steps: [n_kinds][cap]Step = undefined;
threadlocal var head: [n_kinds]usize = .{0} ** n_kinds;
threadlocal var tail: [n_kinds]usize = .{0} ** n_kinds;
threadlocal var calls: [n_kinds]usize = .{0} ** n_kinds;
threadlocal var last: Step = std.mem.zeroes(Step);
threadlocal var errq: c_ulong = 0;
threadlocal var errno_g: c_int = 0;
threadlocal var unexpected: usize = 0;
threadlocal var dirty_io: usize = 0; // I/O calls made with a non-empty error queue (M6)
threadlocal var oversize: usize = 0; // scripted n larger than the buffer nbtls passed
threadlocal var last_write_len: usize = 0;
threadlocal var has_bio: c_int = 0;
threadlocal var fd_valid: c_int = 1;
threadlocal var up_ref_ret: c_int = 1;
threadlocal var set_fd_ret: c_int = 1;
threadlocal var refs: isize = 0;
threadlocal var prepared: usize = 0;
threadlocal var ktls_tx: c_int = 0;
threadlocal var ktls_rx: c_int = 0;
threadlocal var opt_ktls: c_int = 0; // SSL_OP_ENABLE_KTLS as nbtls left it
threadlocal var opt_no_reneg: c_int = 0;
threadlocal var is_tls13: c_int = 0;
threadlocal var wbio_free: ?*const fn (?*anyopaque) callconv(.c) void = null;
threadlocal var wbio_arg: ?*anyopaque = null;
threadlocal var wbio_installs: usize = 0;
threadlocal var wbio_cb: ?*const fn (?*anyopaque, ?*const anyopaque, usize) callconv(.c) c_int = null;
/// W2: SSL_get_state as the spill sees it
threadlocal var state_g: c_int = 1;
/// G1: what SSL_get_negotiated_group returns
threadlocal var group_g: c_int = 0;
/// W2: bytes the socket still takes before write(2) says EAGAIN
threadlocal var fd_room: usize = std.math.maxInt(usize);
/// W2: bytes fed through the wbio (pattern position) and written to the fd,
/// and fd bytes that broke the pattern (lost, reordered or duplicated)
threadlocal var wbio_fed: u64 = 0;
threadlocal var fd_out: u64 = 0;
threadlocal var fd_mismatch: u64 = 0;
threadlocal var msg_cb: ?*const fn (c_int, c_int, c_int, ?*const anyopaque, usize, ?*anyopaque, ?*anyopaque) callconv(.c) void = null;
/// O2: called once from inside the next OpenSSL I/O call, i.e. while an nbtls
/// call is in progress (deterministic stand-in for a second thread)
threadlocal var reenter: ?*const fn () callconv(.c) void = null;

// ---------------------------------------------------------------- control API

export fn nbtls_model_reset() void {
    head = .{0} ** n_kinds;
    tail = .{0} ** n_kinds;
    calls = .{0} ** n_kinds;
    last = std.mem.zeroes(Step);
    errq = 0;
    errno_g = 0;
    unexpected = 0;
    dirty_io = 0;
    oversize = 0;
    last_write_len = 0;
    has_bio = 0;
    fd_valid = 1;
    up_ref_ret = 1;
    set_fd_ret = 1;
    refs = 0;
    prepared = 0;
    ktls_tx = 0;
    ktls_rx = 0;
    opt_ktls = 0;
    opt_no_reneg = 0;
    is_tls13 = 0;
    wbio_free = null;
    wbio_arg = null;
    wbio_installs = 0;
    wbio_cb = null;
    state_g = 1;
    group_g = 0;
    fd_room = std.math.maxInt(usize);
    wbio_fed = 0;
    fd_out = 0;
    fd_mismatch = 0;
    msg_cb = null;
    reenter = null;
}

export fn nbtls_model_set_reenter(cb: ?*const fn () callconv(.c) void) void {
    reenter = cb;
}

export fn nbtls_model_opt_ktls() c_int {
    return opt_ktls;
}
export fn nbtls_model_opt_no_reneg() c_int {
    return opt_no_reneg;
}
export fn nbtls_model_has_msg_cb() c_int {
    return @intFromBool(msg_cb != null);
}
/// W1: spill wbios installed since reset, and whether one is still attached
export fn nbtls_model_wbio_installs() usize {
    return wbio_installs;
}
export fn nbtls_model_wbio_attached() c_int {
    return @intFromBool(wbio_arg != null);
}
/// W2: the byte at stream position i is pattern(i)
fn pattern(i: u64) u8 {
    return @truncate(i *% 2654435761 >> 7);
}

/// W2: OpenSSL writes `len` bytes through the spill wbio in handshake state
/// `state` (as from inside SSL_read). Returns the wbio's result (1 / 0); the
/// pattern position advances only when the write is taken.
export fn nbtls_model_wbio_write(len: usize, state: c_int) c_int {
    const cb = wbio_cb orelse return -1;
    const buf = std.heap.c_allocator.alloc(u8, len) catch return -2;
    defer std.heap.c_allocator.free(buf);
    for (buf, 0..) |*b, k| b.* = pattern(wbio_fed + k);
    const before = state_g;
    state_g = state;
    defer state_g = before;
    const r = cb(wbio_arg, buf.ptr, len);
    // a refused write may have reached the fd in part (the session is FAILED
    // then); tests stop feeding a session after a refusal
    if (r == 1) wbio_fed += len;
    return r;
}
export fn nbtls_model_set_group(v: c_int) void {
    group_g = v;
}
export fn nbtls_model_set_fd_room(n: usize) void {
    fd_room = n;
}
export fn nbtls_model_fd_out() u64 {
    return fd_out;
}
export fn nbtls_model_wbio_fed() u64 {
    return wbio_fed;
}
export fn nbtls_model_fd_mismatch() u64 {
    return fd_mismatch;
}
export fn nbtls_model_set_tls13(v: c_int) void {
    is_tls13 = v;
}
/// Deliver one protocol message to nbtls's msg callback (if any), as OpenSSL would.
export fn nbtls_model_deliver(content_type: c_int, first_byte: u8, write_p: c_int) void {
    const cb = msg_cb orelse return;
    const msg = [_]u8{ first_byte, 0, 0, 0 };
    cb(write_p, 0x0304, content_type, &msg, msg.len, @ptrFromInt(0x1000), null);
}

export fn nbtls_model_push(kind: c_int, ret: c_int, n: usize, ssl_error: c_int, errno_v: c_int, err: c_ulong, reason: c_int) void {
    const k: usize = @intCast(kind);
    std.debug.assert(tail[k] - head[k] < cap);
    steps[k][tail[k] % cap] = .{ .ret = ret, .n = n, .ssl_error = ssl_error, .errno_v = errno_v, .err = err, .reason = reason };
    tail[k] += 1;
}

/// Simulate errors the caller left on the thread's queue before calling nbtls.
export fn nbtls_model_set_errq(e: c_ulong) void {
    errq = e;
}
export fn nbtls_model_calls(kind: c_int) usize {
    return calls[@intCast(kind)];
}
export fn nbtls_model_pending(kind: c_int) usize {
    const k: usize = @intCast(kind);
    return tail[k] - head[k];
}
export fn nbtls_model_unexpected() usize {
    return unexpected;
}
export fn nbtls_model_dirty_io() usize {
    return dirty_io;
}
export fn nbtls_model_oversize() usize {
    return oversize;
}
export fn nbtls_model_errq() c_ulong {
    return errq;
}
export fn nbtls_model_last_write_len() usize {
    return last_write_len;
}
export fn nbtls_model_refs() isize {
    return refs;
}
export fn nbtls_model_prepared() usize {
    return prepared;
}
export fn nbtls_model_set_has_bio(v: c_int) void {
    has_bio = v;
}
export fn nbtls_model_set_fd_valid(v: c_int) void {
    fd_valid = v;
}
export fn nbtls_model_set_up_ref_ret(v: c_int) void {
    up_ref_ret = v;
}
export fn nbtls_model_set_set_fd_ret(v: c_int) void {
    set_fd_ret = v;
}
export fn nbtls_model_set_ktls(tx: c_int, rx: c_int) void {
    ktls_tx = tx;
    ktls_rx = rx;
}

// ---------------------------------------------------------------- nbtls_sys.h

fn io(kind: Kind) ?Step {
    const k: usize = @intCast(@intFromEnum(kind));
    calls[k] += 1;
    if (errq != 0) dirty_io += 1;
    if (reenter) |cb| {
        reenter = null;
        cb();
    }
    if (head[k] == tail[k]) {
        unexpected += 1;
        last = .{ .ret = -1, .n = 0, .ssl_error = NBTLS_SYS_SSL_ERROR_SSL, .errno_v = 0, .err = 0, .reason = 0 };
        return null;
    }
    const st = steps[k][head[k] % cap];
    head[k] += 1;
    last = st;
    errq = st.err;
    errno_g = st.errno_v;
    return st;
}

export fn nbtls_sys_ssl_up_ref(s: ?*anyopaque) c_int {
    _ = s;
    if (up_ref_ret == 1) refs += 1;
    return up_ref_ret;
}
export fn nbtls_sys_ssl_free(s: ?*anyopaque) void {
    _ = s;
    refs -= 1;
}
export fn nbtls_sys_ssl_has_bio(s: ?*anyopaque) c_int {
    _ = s;
    return has_bio;
}
export fn nbtls_sys_ssl_set_fd(s: ?*anyopaque, fd: c_int) c_int {
    _ = .{ s, fd };
    if (set_fd_ret == 1) has_bio = 1;
    return set_fd_ret;
}
export fn nbtls_sys_ssl_prepare(s: ?*anyopaque, client: c_int, ktls: c_int, no_reneg: c_int) void {
    _ = .{ s, client };
    prepared += 1;
    opt_ktls = ktls;
    opt_no_reneg = no_reneg;
}
export fn nbtls_sys_ssl_is_tls13(s: ?*const anyopaque) c_int {
    _ = s;
    return is_tls13;
}
export fn nbtls_sys_ssl_clear_ktls(s: ?*anyopaque) void {
    _ = s;
    opt_ktls = 0;
}
export fn nbtls_sys_ssl_set_msg_callback(s: ?*anyopaque, cb: ?*const fn (c_int, c_int, c_int, ?*const anyopaque, usize, ?*anyopaque, ?*anyopaque) callconv(.c) void) void {
    _ = s;
    msg_cb = cb;
}
export fn nbtls_sys_ssl_do_handshake(s: ?*anyopaque) c_int {
    _ = s;
    const st = io(.handshake) orelse return -1;
    return st.ret;
}
export fn nbtls_sys_ssl_read_ex(s: ?*anyopaque, buf: ?*anyopaque, num: usize, readbytes: *usize) c_int {
    _ = s;
    const st = io(.read) orelse return 0;
    if (st.ret == 1) {
        if (st.n > num) oversize += 1;
        const n = @min(st.n, num);
        const p: [*]u8 = @ptrCast(buf.?);
        @memset(p[0..n], 0xA5);
        readbytes.* = n;
    }
    return st.ret;
}
export fn nbtls_sys_ssl_write_ex(s: ?*anyopaque, buf: ?*const anyopaque, num: usize, written: *usize) c_int {
    _ = .{ s, buf };
    last_write_len = num;
    const st = io(.write) orelse return 0;
    if (st.ret == 1) {
        if (st.n > num) oversize += 1;
        written.* = @min(st.n, num);
    }
    return st.ret;
}
export fn nbtls_sys_ssl_shutdown(s: ?*anyopaque) c_int {
    _ = s;
    const st = io(.shutdown) orelse return -1;
    return st.ret;
}
export fn nbtls_sys_ssl_get_error(s: ?*const anyopaque, ret: c_int) c_int {
    _ = .{ s, ret };
    return last.ssl_error;
}
export fn nbtls_sys_ssl_negotiated_group(s: ?*const anyopaque) c_int {
    _ = s;
    return group_g;
}
export fn nbtls_sys_ssl_get_state(s: ?*const anyopaque) c_int {
    _ = s;
    return state_g;
}
export fn nbtls_sys_ssl_ktls_send(s: ?*anyopaque) c_int {
    _ = s;
    return ktls_tx;
}
export fn nbtls_sys_ssl_ktls_recv(s: ?*anyopaque) c_int {
    _ = s;
    return ktls_rx;
}
export fn nbtls_sys_ssl_set_cb_wbio(s: ?*anyopaque, fd: c_int, cb: ?*const fn (?*anyopaque, ?*const anyopaque, usize) callconv(.c) c_int, free_cb: ?*const fn (?*anyopaque) callconv(.c) void, arg: ?*anyopaque) c_int {
    _ = .{ s, fd };
    wbio_cb = cb;
    wbio_free = free_cb;
    wbio_arg = arg;
    wbio_installs += 1;
    return 1;
}
export fn nbtls_sys_ssl_restore_wbio(s: ?*anyopaque) void {
    _ = s;
    if (wbio_arg) |a| wbio_free.?(a); // as freeing the BIO would
    wbio_arg = null;
}
export fn nbtls_sys_fd_write(fd: c_int, buf: ?*const anyopaque, len: usize) c_long {
    _ = fd;
    if (fd_room == 0) {
        errno_g = NBTLS_SYS_EAGAIN;
        return -1;
    }
    const n = @min(len, fd_room);
    if (fd_room != std.math.maxInt(usize)) fd_room -= n;
    const p: [*]const u8 = @ptrCast(buf.?);
    for (p[0..n], 0..) |b, k| {
        if (b != pattern(fd_out + k)) fd_mismatch += 1;
    }
    fd_out += n;
    return @intCast(n);
}
export fn nbtls_sys_err_clear() void {
    errq = 0;
}
export fn nbtls_sys_err_peek() c_ulong {
    return errq;
}
export fn nbtls_sys_err_reason(e: c_ulong) c_int {
    _ = e;
    return last.reason;
}
export fn nbtls_sys_err_string(e: c_ulong, buf: [*c]u8, len: usize) usize {
    _ = e;
    if (len == 0) return 0;
    const msg = "model error";
    const n = @min(msg.len, len - 1);
    @memcpy(buf[0..n], msg[0..n]);
    buf[n] = 0;
    return n;
}
export fn nbtls_sys_errno_get() c_int {
    return errno_g;
}
export fn nbtls_sys_errno_set(v: c_int) void {
    errno_g = v;
}
export fn nbtls_sys_fd_valid(fd: c_int) c_int {
    _ = fd;
    return fd_valid;
}
