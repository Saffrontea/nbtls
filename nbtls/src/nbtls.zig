// SPDX-License-Identifier: BSD-2-Clause
//! nbtls — non-blocking TLS I/O engine over a socket BIO (see ../CONTRACT.md).
//!
//! Property IDs in comments refer to CONTRACT.md. All OpenSSL / libc access
//! goes through abi/nbtls_sys.h (values and 1:1 forwarders, checked against the
//! real headers by the C compiler).

const std = @import("std");

/// Safety-check failures (ReleaseSafe) print the message with write(2) and
/// abort. Deliberately not std.debug's handlers: they write through std.Io,
/// which links Io.Threaded (thread spawning) into every consumer (-lpthread).
pub const panic = std.debug.FullPanic(nbtlsPanic);

fn nbtlsPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    _ = first_trace_addr;
    const prefix = "nbtls: panic: ";
    _ = std.c.write(2, prefix, prefix.len);
    _ = std.c.write(2, msg.ptr, msg.len);
    _ = std.c.write(2, "\n", 1);
    std.c.abort();
}

const h = @cImport(@cInclude("nbtls.h"));
const sys = @cImport(@cInclude("nbtls_sys.h"));

const Ssl = sys.nbtls_sys_ssl;

/// S6/S9: at most this much is handed to one SSL_write_ex. OpenSSL keeps a
/// retried write going until its whole buffer is out (A3), so without a cap a
/// huge nbtls_write reports no progress for as long as the transfer takes.
const max_write: usize = 64 * 1024;

/// W1: with the spill wbio, one SSL_write_ex gets at most one record's worth,
/// and only when the spill is empty, so app data in the spill never exceeds
/// one record.
const max_record_plain: usize = 16384;

/// W1: write-side buffer behind the callback wbio of a TLS 1.3 session.
/// Writes go straight to the socket; only what the socket does not take
/// (EAGAIN) is kept here, so OpenSSL never has a write pending and can send
/// records of its own (KeyUpdate response, the answer to a post-handshake
/// CertificateRequest) from inside SSL_read. Owned by the BIO (freed with it),
/// so it stays valid for as long as the SSL uses it.
///
/// W2a: the held bytes are a FIFO of 16 KiB chunks, allocated as refused
/// bytes arrive and freed as soon as they are written; nothing is held (and
/// nothing allocated) while the socket keeps up.
/// W2b/W2c: every write is classified by SSL_get_state at that moment; each
/// class has its own limit, checked before anything is allocated.
const Spill = struct {
    const chunk_size: usize = 16 * 1024;
    const Chunk = struct {
        next: ?*Chunk = null,
        data: [chunk_size]u8 = undefined,
    };

    /// W2c ordinary: one TLS 1.3 record at its largest (5 + 2^14 + 256) plus
    /// 16 KiB for records OpenSSL writes while reading (KeyUpdate answers,
    /// alerts)
    const ordinary_max: usize = 5 + 16384 + 256 + 16384;
    /// W2c answer: the largest answer to a post-handshake CertificateRequest
    /// the protocol allows, in records of 2^14 (5 + 1 + 16 B overhead each):
    /// Certificate / CompressedCertificate, CertificateVerify, Finished.
    const answer_max: usize = blk: {
        const msgs = [_]usize{ 4 + ((1 << 24) - 1), 4 + 2 + 2 + ((1 << 16) - 1), 4 + 48 };
        var total: usize = 0;
        for (msgs) |m| total += m + (std.math.divCeil(usize, m, 16384) catch unreachable) * (5 + 1 + 16);
        break :blk total;
    };
    comptime {
        std.debug.assert(answer_max == 16_865_496); // CONTRACT W2c
    }

    const Class = enum { ordinary, answer };

    fd: c_int,
    /// the SSL this BIO belongs to (it owns the BIO, so it outlives every
    /// write); only read with SSL_get_state (W2b)
    ssl: *Ssl,
    /// bytes held; > 0 exactly when `head` is non-null
    len: usize = 0,
    head: ?*Chunk = null,
    tail: ?*Chunk = null,
    /// read position in `head`
    head_off: usize = 0,
    /// bytes used in `tail`
    tail_len: usize = 0,
    /// stream positions (bytes ever appended / ever written out of the spill)
    appended: u64 = 0,
    drained: u64 = 0,
    /// W2c: the answer bytes held lie in [ans_start, ans_end) of the stream
    ans_start: u64 = 0,
    ans_end: u64 = 0,
    /// W2c: the state of the latest answer-class write (null: none yet), to
    /// tell a new answer (after CW_FINISHED) from the rest of the current one
    last_answer_state: ?c_int = null,

    const Flush = enum { empty, again, failed };

    fn heldAnswer(self: *const Spill) usize {
        const from = @max(self.ans_start, self.drained);
        return if (self.ans_end > from) @intCast(self.ans_end - from) else 0;
    }

    /// Write the held bytes to the socket until none are left or write(2)
    /// says EAGAIN. .failed leaves errno set.
    fn flush(self: *Spill) Flush {
        while (self.head) |c| {
            const end = if (c == self.tail) self.tail_len else chunk_size;
            switch (put(self.fd, c.data[self.head_off..end])) {
                .wrote => |n| {
                    self.head_off += n;
                    self.len -= n;
                    self.drained += n;
                    if (self.head_off == end) self.popHead();
                },
                .again => return .again,
                .failed => return .failed,
            }
        }
        return .empty;
    }

    fn popHead(self: *Spill) void {
        const c = self.head.?;
        self.head = c.next;
        self.head_off = 0;
        if (self.head == null) {
            self.tail = null;
            self.tail_len = 0;
        }
        std.heap.c_allocator.destroy(c);
    }

    fn release(self: *Spill) void {
        while (self.head != null) self.popHead();
        self.len = 0;
    }

    const Put = union(enum) { wrote: usize, again, failed };

    fn put(fd: c_int, b: []const u8) Put {
        while (true) {
            const r = sys.nbtls_sys_fd_write(fd, b.ptr, b.len);
            if (r >= 0) return .{ .wrote = @intCast(r) };
            const e = sys.nbtls_sys_errno_get();
            if (e == sys.NBTLS_SYS_EINTR) continue;
            if (e == sys.NBTLS_SYS_EAGAIN or e == sys.NBTLS_SYS_EWOULDBLOCK) return .again;
            return .failed;
        }
    }

    fn classOf(st: c_int) Class {
        if (st == sys.NBTLS_SYS_TLS_ST_CW_CERT or st == sys.NBTLS_SYS_TLS_ST_CW_COMP_CERT or
            st == sys.NBTLS_SYS_TLS_ST_CW_CERT_VRFY or st == sys.NBTLS_SYS_TLS_ST_CW_FINISHED) return .answer;
        return .ordinary;
    }

    /// W2c: may `n` more bytes of class `c` (written in state `st`) be held?
    fn admits(self: *const Spill, c: Class, st: c_int, n: usize) bool {
        const ans = self.heldAnswer();
        switch (c) {
            .ordinary => return self.len - ans + n <= ordinary_max,
            .answer => {
                if (ans > 0) {
                    // one answer at a time; its writes come back to back (A20)
                    const new_answer = (st == sys.NBTLS_SYS_TLS_ST_CW_CERT or st == sys.NBTLS_SYS_TLS_ST_CW_COMP_CERT) and
                        self.last_answer_state == sys.NBTLS_SYS_TLS_ST_CW_FINISHED;
                    if (new_answer or self.ans_end != self.appended) return false;
                }
                return ans + n <= answer_max;
            },
        }
    }

    /// Append `b` (admitted already). Every chunk needed is allocated before
    /// anything is changed, so a failed allocation leaves the spill as it was.
    fn append(self: *Spill, c: Class, b: []const u8) bool {
        const room = if (self.tail != null) chunk_size - self.tail_len else 0;
        var fresh: ?*Chunk = null; // new chunks, in order
        var fresh_tail: ?*Chunk = null;
        if (b.len > room) {
            const need = std.math.divCeil(usize, b.len - room, chunk_size) catch unreachable;
            for (0..need) |_| {
                const nc = std.heap.c_allocator.create(Chunk) catch {
                    while (fresh) |f| {
                        fresh = f.next;
                        std.heap.c_allocator.destroy(f);
                    }
                    return false;
                };
                nc.* = .{};
                if (fresh_tail) |t| t.next = nc else fresh = nc;
                fresh_tail = nc;
            }
        }
        if (c == .answer) {
            if (self.heldAnswer() == 0) self.ans_start = self.appended;
            self.ans_end = self.appended + b.len;
        }
        var off: usize = 0;
        if (room > 0) {
            const k = @min(room, b.len);
            @memcpy(self.tail.?.data[self.tail_len..][0..k], b[0..k]);
            self.tail_len += k;
            off = k;
        }
        if (fresh) |f| {
            if (self.tail) |t| t.next = f else self.head = f;
            var cur: ?*Chunk = f;
            while (cur) |cc| : (cur = cc.next) {
                const k = @min(chunk_size, b.len - off);
                @memcpy(cc.data[0..k], b[off..][0..k]);
                off += k;
                self.tail = cc;
                self.tail_len = k;
            }
        }
        self.len += b.len;
        self.appended += b.len;
        return true;
    }

    /// One write from OpenSSL in handshake state `st`: everything is taken
    /// (to the socket or the spill) or the call fails with errno set; never
    /// a retry (W1).
    fn take(self: *Spill, st: c_int, b: []const u8) bool {
        const c = classOf(st);
        defer {
            if (c == .answer) self.last_answer_state = st;
        }
        if (self.len > 0 and self.flush() == .failed) return false; // older bytes first
        var off: usize = 0;
        if (self.len == 0) {
            while (off < b.len) {
                switch (put(self.fd, b[off..])) {
                    .wrote => |n| off += n,
                    .again => break,
                    .failed => return false,
                }
            }
        }
        const rest = b[off..];
        if (rest.len == 0) return true;
        if (!self.admits(c, st, rest.len)) { // W2c, before any allocation
            sys.nbtls_sys_errno_set(sys.NBTLS_SYS_ENOBUFS);
            return false;
        }
        if (!self.append(c, rest)) {
            sys.nbtls_sys_errno_set(sys.NBTLS_SYS_ENOMEM);
            return false;
        }
        return true;
    }

    fn bioWrite(arg: ?*anyopaque, data: ?*const anyopaque, len: usize) callconv(.c) c_int {
        const self: *Spill = @ptrCast(@alignCast(arg.?));
        const b = @as([*]const u8, @ptrCast(data.?))[0..len];
        return @intFromBool(self.take(sys.nbtls_sys_ssl_get_state(self.ssl), b));
    }

    fn bioFree(arg: ?*anyopaque) callconv(.c) void {
        const self: *Spill = @ptrCast(@alignCast(arg.?));
        self.release();
        std.heap.c_allocator.destroy(self);
    }
};

const State = enum { handshaking, established, failed };

const Session = struct {
    ssl: *Ssl,
    fd: c_int,
    state: State = .handshaking, // NEW/HANDSHAKING until the handshake completes
    /// S4: sticky read-side end (NBTLS_EOF or NBTLS_TRUNCATED)
    read_end: ?h.nbtls_status = null,
    /// sticky write-side end (NBTLS_TRUNCATED when the peer is gone)
    write_end: ?h.nbtls_status = null,
    /// O3 / S8: a nbtls_write returned NBTLS_WANT_* and has not completed yet
    write_pending: ?usize = null,
    /// W1: the spill wbio of a TLS 1.3 session (owned by the BIO)
    spill: ?*Spill = null,
    /// W1: bytes SSL_write_ex took whose record is still (partly) in the spill;
    /// reported by the retried nbtls_write once the spill is empty
    accepted: usize = 0,
    /// W1 / S8: close_notify was handed to the spill wbio
    close_queued: bool = false,
    shutdown_started: bool = false,
    /// S8: final shutdown status (NBTLS_OK or NBTLS_TRUNCATED), returned again by later calls
    shutdown_done: ?h.nbtls_status = null,
    /// E3
    last_errno: c_int = 0,
    err_len: usize = 0,
    err_buf: [h.NBTLS_ERROR_MAX - 1]u8 = undefined, // text only; the caller's buffer holds the NUL (M7)
    /// O2: set while an nbtls call runs on this session
    busy: std.atomic.Value(bool) = .init(false),

    fn fromHandle(p: ?*h.nbtls_session) ?*Session {
        return @ptrCast(@alignCast(p));
    }

    /// O2: enter the session, or null if another call is in progress on it.
    /// acquire/release also orders calls made from different threads one after
    /// the other, so the session and its SSL never see a data race.
    fn enter(p: ?*const h.nbtls_session) ?*Session {
        const self: *Session = @ptrCast(@alignCast(@constCast(p) orelse return null));
        if (self.busy.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return null;
        return self;
    }
    fn leave(self: *Session) void {
        self.busy.store(false, .release);
    }

    fn setError(self: *Session, errno_v: c_int, e: c_ulong, comptime fallback: []const u8) void {
        self.last_errno = errno_v;
        if (e != 0) {
            var tmp: [h.NBTLS_ERROR_MAX]u8 = undefined; // ERR_error_string_n wants room for its NUL
            const n = @min(sys.nbtls_sys_err_string(e, &tmp, tmp.len), self.err_buf.len);
            @memcpy(self.err_buf[0..n], tmp[0..n]);
            self.err_len = n;
        } else if (errno_v != 0) {
            var w: std.Io.Writer = .fixed(&self.err_buf);
            w.print("{s} (errno {d})", .{ fallback, errno_v }) catch {}; // full buffer: keep what fits
            self.err_len = w.end;
        } else {
            const n = @min(fallback.len, self.err_buf.len);
            @memcpy(self.err_buf[0..n], fallback[0..n]);
            self.err_len = n;
        }
    }

    const Dir = enum { read, write };

    /// W1: empty the spill; NBTLS_OK when empty, NBTLS_WANT_WRITE after EAGAIN
    /// (S10), else the E1 status of the failed write(2).
    fn flushSpill(self: *Session, sp: *Spill) h.nbtls_status {
        switch (sp.flush()) {
            .empty => return h.NBTLS_OK,
            .again => return h.NBTLS_WANT_WRITE,
            .failed => {
                const errno_v = sys.nbtls_sys_errno_get();
                if (errno_v == sys.NBTLS_SYS_ECONNRESET or errno_v == sys.NBTLS_SYS_EPIPE) {
                    self.setError(errno_v, 0, "connection reset / peer gone");
                    return h.NBTLS_TRUNCATED;
                }
                self.setError(errno_v, 0, "system error");
                self.state = .failed; // S3
                return h.NBTLS_ERROR;
            },
        }
    }

    /// W1: after the handshake of a TLS 1.3 session without KTLS TX, route
    /// writes through the spill. false = out of memory.
    fn installSpill(self: *Session) bool {
        if (sys.nbtls_sys_ssl_is_tls13(self.ssl) == 0 or sys.nbtls_sys_ssl_ktls_send(self.ssl) != 0) return true;
        const sp = std.heap.c_allocator.create(Spill) catch return false;
        sp.* = .{ .fd = self.fd, .ssl = self.ssl };
        if (sys.nbtls_sys_ssl_set_cb_wbio(self.ssl, self.fd, Spill.bioWrite, Spill.bioFree, sp) != 1) {
            std.heap.c_allocator.destroy(sp);
            return false;
        }
        self.spill = sp;
        return true;
    }

    /// nbtls_write with the spill wbio (W1). The bytes of one SSL_write_ex
    /// are reported (NBTLS_OK) only once their record has left the spill.
    fn writeSpilled(self: *Session, sp: *Spill, buf: [*c]const u8, len: usize, out_n: [*c]usize) h.nbtls_status {
        if (sp.len > 0) {
            const f = self.flushSpill(sp);
            if (f == h.NBTLS_WANT_WRITE) {
                self.write_pending = len;
                return f;
            }
            if (f != h.NBTLS_OK) {
                self.write_pending = null;
                self.accepted = 0;
                if (f == h.NBTLS_TRUNCATED) self.write_end = h.NBTLS_TRUNCATED;
                return f;
            }
        }
        if (self.accepted != 0) {
            out_n.* = self.accepted;
            self.accepted = 0;
            self.write_pending = null;
            return h.NBTLS_OK;
        }
        const chunk = @min(len, max_record_plain);
        sys.nbtls_sys_err_clear();
        var n: usize = 0;
        const r = sys.nbtls_sys_ssl_write_ex(self.ssl, buf, chunk, &n);
        const errno_v = sys.nbtls_sys_errno_get();
        if (r == 1) {
            std.debug.assert(n >= 1 and n <= chunk); // A3; S6
            if (sp.len == 0) {
                self.write_pending = null;
                out_n.* = n;
                return h.NBTLS_OK;
            }
            // the rest of the record is in the spill because write(2) said EAGAIN (S10)
            self.accepted = n;
            self.write_pending = len;
            return h.NBTLS_WANT_WRITE;
        }
        const st = self.classify(r, errno_v, .write);
        if (st == h.NBTLS_WANT_READ or st == h.NBTLS_WANT_WRITE) {
            self.write_pending = len;
        } else {
            self.write_pending = null;
            if (st == h.NBTLS_TRUNCATED or st == h.NBTLS_EOF) self.write_end = h.NBTLS_TRUNCATED;
        }
        return st;
    }

    /// S8 with the spill wbio: close_notify is in the spill; done once it is out.
    fn finishShutdown(self: *Session, sp: *Spill) h.nbtls_status {
        const f = self.flushSpill(sp);
        if (f == h.NBTLS_OK) {
            self.shutdown_done = h.NBTLS_OK;
        } else if (f == h.NBTLS_TRUNCATED) {
            self.write_end = h.NBTLS_TRUNCATED;
            self.shutdown_done = h.NBTLS_TRUNCATED;
        }
        return f;
    }

    /// E1. `ret`/`errno_v` are taken immediately after the OpenSSL call.
    fn classify(self: *Session, ret: c_int, errno_v: c_int, dir: Dir) h.nbtls_status {
        const e = sys.nbtls_sys_ssl_get_error(self.ssl, ret);
        const q = sys.nbtls_sys_err_peek();
        const st: h.nbtls_status = blk: {
            if (e == sys.NBTLS_SYS_SSL_ERROR_WANT_READ) break :blk h.NBTLS_WANT_READ;
            if (e == sys.NBTLS_SYS_SSL_ERROR_WANT_WRITE) break :blk h.NBTLS_WANT_WRITE;
            if (e == sys.NBTLS_SYS_SSL_ERROR_ZERO_RETURN) break :blk h.NBTLS_EOF;
            if (e == sys.NBTLS_SYS_SSL_ERROR_SSL) {
                if (q != 0 and sys.nbtls_sys_err_reason(q) == sys.NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING) {
                    self.setError(errno_v, q, "unexpected EOF");
                    break :blk h.NBTLS_TRUNCATED;
                }
                self.setError(errno_v, q, "TLS error");
                break :blk h.NBTLS_ERROR;
            }
            if (e == sys.NBTLS_SYS_SSL_ERROR_SYSCALL) {
                if (errno_v == sys.NBTLS_SYS_ECONNRESET or errno_v == sys.NBTLS_SYS_EPIPE) {
                    self.setError(errno_v, q, "connection reset / peer gone");
                    break :blk h.NBTLS_TRUNCATED;
                }
                if (errno_v == 0 and q == 0) {
                    self.setError(0, 0, "transport closed without close_notify");
                    break :blk h.NBTLS_TRUNCATED;
                }
                if (errno_v == sys.NBTLS_SYS_EAGAIN or errno_v == sys.NBTLS_SYS_EWOULDBLOCK or errno_v == sys.NBTLS_SYS_EINTR)
                    break :blk if (dir == .read) h.NBTLS_WANT_READ else h.NBTLS_WANT_WRITE;
                self.setError(errno_v, q, "system error");
                break :blk h.NBTLS_ERROR;
            }
            self.setError(errno_v, q, "unexpected SSL_get_error result");
            break :blk h.NBTLS_ERROR;
        };
        if (st == h.NBTLS_ERROR) self.state = .failed; // S3
        return st;
    }
};

export fn nbtls_abi_version() u32 {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    return h.NBTLS_ABI_VERSION;
}

const build_options = @import("build_options");
const group = @import("group.zig");

/// B2: features of this build; the QUIC part is compiled in only with -Dquic.
export fn nbtls_features() u32 {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    return if (build_options.quic) h.NBTLS_FEATURE_QUIC else 0;
}

comptime {
    if (build_options.quic) _ = @import("quic.zig");
}

test {
    if (build_options.quic) _ = @import("quic.zig");
}

/// K6: msg callback installed with NBTLS_F_KTLS_TLS12. At ServerHello (sent by a
/// server, received by a client) the version is final; a TLS 1.3 session
/// drops SSL_OP_ENABLE_KTLS before any key is installed, so it stays in
/// userland (KeyUpdate-safe). OpenSSL consults the option when it installs
/// keys (A13).
fn gateKtlsToTls12(write_p: c_int, version: c_int, content_type: c_int, buf: ?*const anyopaque, len: usize, s: ?*Ssl, arg: ?*anyopaque) callconv(.c) void {
    _ = .{ write_p, version, arg };
    if (content_type != sys.NBTLS_SYS_SSL3_RT_HANDSHAKE or len == 0 or buf == null) return;
    const msg_type = @as([*]const u8, @ptrCast(buf.?))[0];
    if (msg_type != sys.NBTLS_SYS_SSL3_MT_SERVER_HELLO) return;
    if (sys.nbtls_sys_ssl_is_tls13(s) != 0) sys.nbtls_sys_ssl_clear_ktls(s);
}

export fn nbtls_new(ssl_in: ?*h.struct_ssl_st, fd: c_int, role: h.nbtls_role, flags: u32) ?*h.nbtls_session {
    defer sys.nbtls_sys_err_clear();
    // same C type (struct ssl_st) seen through two @cImports
    const ssl: *Ssl = @ptrCast(ssl_in orelse return null);
    const ktls_flags: u32 = h.NBTLS_F_KTLS | h.NBTLS_F_KTLS_TLS12;
    // M1: validate everything before changing anything
    if (role != h.NBTLS_ROLE_SERVER and role != h.NBTLS_ROLE_CLIENT) return null;
    if (flags & ~ktls_flags != 0) return null;
    if (flags & ktls_flags == ktls_flags) return null; // at most one KTLS mode
    if (fd < 0 or sys.nbtls_sys_fd_valid(fd) == 0) return null;
    if (sys.nbtls_sys_ssl_has_bio(ssl) != 0) return null;
    const self = std.heap.c_allocator.create(Session) catch return null;
    if (sys.nbtls_sys_ssl_up_ref(ssl) != 1) {
        std.heap.c_allocator.destroy(self);
        return null;
    }
    if (sys.nbtls_sys_ssl_set_fd(ssl, fd) != 1) {
        sys.nbtls_sys_ssl_free(ssl); // drop the reference just taken; no BIO was attached
        std.heap.c_allocator.destroy(self);
        return null;
    }
    const any_ktls = flags & ktls_flags != 0;
    // KTLS cannot rekey (K4): with any KTLS mode, renegotiation is refused up front (K6)
    sys.nbtls_sys_ssl_prepare(ssl, @intFromBool(role == h.NBTLS_ROLE_CLIENT), @intFromBool(any_ktls), @intFromBool(any_ktls));
    if (flags & h.NBTLS_F_KTLS_TLS12 != 0) sys.nbtls_sys_ssl_set_msg_callback(ssl, gateKtlsToTls12);
    self.* = .{ .ssl = ssl, .fd = fd };
    return @ptrCast(self);
}

export fn nbtls_free(p: ?*h.nbtls_session) void {
    defer sys.nbtls_sys_err_clear(); // M6
    const self = Session.fromHandle(p) orelse return; // M5
    // O2: the call in progress would continue on freed memory; stop here instead
    if (self.busy.cmpxchgStrong(false, true, .acquire, .monotonic) != null) @panic("nbtls_free on a session in use (O2)");
    // W3: an empty spill gives the caller's SSL its socket BIO back; one with
    // bytes left stays (it is flushed before the SSL's next write)
    if (self.spill) |sp| if (sp.len == 0) sys.nbtls_sys_ssl_restore_wbio(self.ssl);
    sys.nbtls_sys_ssl_free(self.ssl); // our reference only; BIO_NOCLOSE keeps the fd (M2, A1)
    std.heap.c_allocator.destroy(self);
}

export fn nbtls_handshake(p: ?*h.nbtls_session) h.nbtls_status {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return h.NBTLS_MISUSE; // null, or O2: in use
    defer self.leave();
    switch (self.state) {
        .established => return h.NBTLS_OK, // S1
        .failed => return h.NBTLS_ERROR, // S3
        .handshaking => {},
    }
    sys.nbtls_sys_err_clear();
    const r = sys.nbtls_sys_ssl_do_handshake(self.ssl);
    const errno_v = sys.nbtls_sys_errno_get();
    if (r == 1) {
        if (!self.installSpill()) {
            self.setError(0, 0, "out of memory (write buffer)");
            self.state = .failed;
            return h.NBTLS_ERROR;
        }
        self.state = .established;
        return h.NBTLS_OK;
    }
    const st = self.classify(r, errno_v, .read);
    if (st != h.NBTLS_WANT_READ and st != h.NBTLS_WANT_WRITE) self.state = .failed; // a broken handshake is final
    return st;
}

export fn nbtls_read(p: ?*h.nbtls_session, buf: [*c]u8, len: usize, out_n: [*c]usize) h.nbtls_status {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return h.NBTLS_MISUSE; // null, or O2: in use
    defer self.leave();
    if (self.state == .failed) return h.NBTLS_ERROR; // S3
    if (self.state != .established) return h.NBTLS_MISUSE; // S2
    if (out_n == null or (buf == null and len != 0)) return h.NBTLS_MISUSE;
    if (self.read_end) |st| return st; // S4
    if (len == 0) { // S7
        out_n.* = 0;
        return h.NBTLS_OK;
    }
    // W1: best effort, so records left in the spill go out without waiting
    // for the next write; a failure shows again on that write
    if (self.spill) |sp| if (sp.len > 0) {
        _ = sp.flush();
    };
    sys.nbtls_sys_err_clear();
    var n: usize = 0;
    const r = sys.nbtls_sys_ssl_read_ex(self.ssl, buf, len, &n);
    const errno_v = sys.nbtls_sys_errno_get();
    if (r == 1) {
        std.debug.assert(n >= 1 and n <= len); // A2; M3
        out_n.* = n;
        return h.NBTLS_OK;
    }
    const st = self.classify(r, errno_v, .read);
    if (st == h.NBTLS_EOF or st == h.NBTLS_TRUNCATED) self.read_end = st;
    // W1: bytes still in the spill (e.g. the answer to a post-handshake
    // CertificateRequest, written inside SSL_read, or a blocked nbtls_write's):
    // the peer may send nothing until it has them, or read nothing until we
    // have read, so either event counts (S11). SSL_read saw EAGAIN, and now
    // write(2) did (S10).
    if (st == h.NBTLS_WANT_READ) if (self.spill) |sp| if (sp.len > 0 and sp.flush() == .again) return h.NBTLS_WANT_EITHER;
    return st;
}

export fn nbtls_write(p: ?*h.nbtls_session, buf: [*c]const u8, len: usize, out_n: [*c]usize) h.nbtls_status {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return h.NBTLS_MISUSE; // null, or O2: in use
    defer self.leave();
    if (self.state == .failed) return h.NBTLS_ERROR; // S3
    if (self.state != .established) return h.NBTLS_MISUSE; // S2
    if (self.shutdown_started) return h.NBTLS_MISUSE; // S8
    if (out_n == null or (buf == null and len != 0)) return h.NBTLS_MISUSE;
    if (self.write_end) |st| return st;
    if (self.write_pending) |pending_len| {
        if (pending_len != len) return h.NBTLS_MISUSE; // O3: retry with the same length
    }
    if (len == 0) { // S6
        out_n.* = 0;
        return h.NBTLS_OK;
    }
    if (self.spill) |sp| return self.writeSpilled(sp, buf, len, out_n);
    const chunk = @min(len, max_write); // same for the retry, since len is the same
    sys.nbtls_sys_err_clear();
    var n: usize = 0;
    const r = sys.nbtls_sys_ssl_write_ex(self.ssl, buf, chunk, &n);
    const errno_v = sys.nbtls_sys_errno_get();
    if (r == 1) {
        std.debug.assert(n >= 1 and n <= chunk); // A3; S6
        self.write_pending = null;
        out_n.* = n;
        return h.NBTLS_OK;
    }
    const st = self.classify(r, errno_v, .write);
    if (st == h.NBTLS_WANT_READ or st == h.NBTLS_WANT_WRITE) {
        self.write_pending = len;
    } else {
        self.write_pending = null;
        if (st == h.NBTLS_TRUNCATED or st == h.NBTLS_EOF) self.write_end = h.NBTLS_TRUNCATED;
    }
    return st;
}

export fn nbtls_shutdown(p: ?*h.nbtls_session) h.nbtls_status {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return h.NBTLS_MISUSE; // null, or O2: in use
    defer self.leave();
    if (self.state == .failed) return h.NBTLS_ERROR; // S3
    if (self.state != .established) return h.NBTLS_MISUSE; // S2
    if (self.shutdown_done) |st| return st; // S8: the same final status, no I/O
    if (self.read_end == h.NBTLS_TRUNCATED or self.write_end == h.NBTLS_TRUNCATED) {
        // S8: the peer is gone, or (FIN) OpenSSL already sent it a fatal alert,
        // after which no close_notify may follow; SSL_shutdown would only add an
        // OS- and timing-dependent ERROR ("shutdown while in init").
        self.shutdown_started = true;
        self.shutdown_done = h.NBTLS_TRUNCATED;
        return h.NBTLS_TRUNCATED;
    }
    if (self.write_pending != null) return h.NBTLS_MISUSE; // S8 / A6b
    if (self.close_queued) return self.finishShutdown(self.spill.?);
    self.shutdown_started = true;
    sys.nbtls_sys_err_clear();
    const r = sys.nbtls_sys_ssl_shutdown(self.ssl);
    const errno_v = sys.nbtls_sys_errno_get();
    const sent = r == 0 or r == 1 or // A6a
        // close_notify is out; OpenSSL now waits for the peer's, which we do not (S8, A10)
        sys.nbtls_sys_ssl_get_error(self.ssl, r) == sys.NBTLS_SYS_SSL_ERROR_WANT_READ;
    if (sent) {
        if (self.spill) |sp| { // W1: "out" = in the spill wbio
            self.close_queued = true;
            return self.finishShutdown(sp);
        }
        self.shutdown_done = h.NBTLS_OK;
        return h.NBTLS_OK;
    }
    const st = self.classify(r, errno_v, .write);
    if (st == h.NBTLS_WANT_READ) { // EAGAIN mapped by direction; cannot happen for .write
        return h.NBTLS_WANT_WRITE;
    }
    if (st == h.NBTLS_TRUNCATED or st == h.NBTLS_EOF) { // nobody left to tell
        self.write_end = h.NBTLS_TRUNCATED;
        self.shutdown_done = h.NBTLS_TRUNCATED;
        return h.NBTLS_TRUNCATED;
    }
    return st;
}

export fn nbtls_ktls(p: ?*const h.nbtls_session) u32 {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return 0; // null, or O2: in use
    defer self.leave();
    var bits: u32 = 0;
    if (sys.nbtls_sys_ssl_ktls_send(self.ssl) != 0) bits |= h.NBTLS_KTLS_TX;
    if (sys.nbtls_sys_ssl_ktls_recv(self.ssl) != 0) bits |= h.NBTLS_KTLS_RX;
    return bits;
}

export fn nbtls_last_error(p: ?*const h.nbtls_session, buf: [*c]u8, len: usize) usize {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse { // null, or O2: in use
        if (buf != null and len > 0) buf[0] = 0;
        return 0;
    };
    defer self.leave();
    if (buf != null and len > 0) { // M7
        const n = @min(self.err_len, len - 1);
        @memcpy(buf[0..n], self.err_buf[0..n]);
        buf[n] = 0;
        return n; // bytes written before the NUL, < len: safe to use as a length
    }
    return 0;
}

/// G1: read-only; 0 while another call is in progress (O2).
export fn nbtls_group(p: ?*const h.nbtls_session) u16 {
    defer sys.nbtls_sys_err_clear(); // M6
    const self = Session.enter(p) orelse return 0;
    defer self.leave();
    return group.ofSsl(@ptrCast(self.ssl));
}

/// G2
export fn nbtls_group_name(id: u16) [*c]const u8 {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    return group.name(id) orelse null;
}

export fn nbtls_last_errno(p: ?*const h.nbtls_session) c_int {
    defer sys.nbtls_sys_err_clear(); // M6: on every return path
    const self = Session.enter(p) orelse return 0; // null, or O2: in use
    defer self.leave();
    return self.last_errno;
}

// The exported functions must have exactly the types declared in nbtls.h.
comptime {
    for (.{
        .{ nbtls_abi_version, h.nbtls_abi_version }, .{ nbtls_features, h.nbtls_features },     .{ nbtls_new, h.nbtls_new },               .{ nbtls_free, h.nbtls_free },
        .{ nbtls_handshake, h.nbtls_handshake },     .{ nbtls_read, h.nbtls_read },             .{ nbtls_write, h.nbtls_write },           .{ nbtls_shutdown, h.nbtls_shutdown },
        .{ nbtls_ktls, h.nbtls_ktls },               .{ nbtls_last_error, h.nbtls_last_error }, .{ nbtls_last_errno, h.nbtls_last_errno }, .{ nbtls_group, h.nbtls_group },
        .{ nbtls_group_name, h.nbtls_group_name },
    }) |pair| {
        const Impl = @typeInfo(@TypeOf(pair[0])).@"fn";
        const Decl = @typeInfo(@TypeOf(pair[1])).@"fn";
        if (Impl.return_type != Decl.return_type or Impl.params.len != Decl.params.len)
            @compileError("signature differs from nbtls.h");
        for (Impl.params, Decl.params) |a, b| {
            if (a.type != b.type) @compileError("parameter type differs from nbtls.h");
        }
    }
}

test "nbtls_last_error truncates and NUL-terminates (M7)" {
    var s: Session = .{ .ssl = undefined, .fd = -1 };
    s.setError(0, 0, "abcdefghijklmnop");
    var buf = [_]u8{0xEE} ** 8;
    try std.testing.expectEqual(@as(usize, 4), nbtls_last_error(@ptrCast(&s), &buf, 5)); // bytes written, < len
    try std.testing.expectEqualSlices(u8, "abcd\x00", buf[0..5]);
    try std.testing.expectEqual(@as(u8, 0xEE), buf[5]);
    try std.testing.expectEqual(@as(usize, 0), nbtls_last_error(@ptrCast(&s), &buf, 0));
    var full: [h.NBTLS_ERROR_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 16), nbtls_last_error(@ptrCast(&s), &full, full.len));
}

test "error text fits NBTLS_ERROR_MAX on every path (M7)" {
    var s: Session = .{ .ssl = undefined, .fd = -1 };
    var buf: [h.NBTLS_ERROR_MAX]u8 = undefined;
    s.setError(0, 0, "x" ** 400); // fallback longer than the buffer
    try std.testing.expectEqual(@as(usize, h.NBTLS_ERROR_MAX - 1), nbtls_last_error(@ptrCast(&s), &buf, buf.len));
    try std.testing.expectEqual(@as(u8, 0), buf[buf.len - 1]);
    s.setError(104, 0, "y" ** 400); // "<fallback> (errno N)" longer than the buffer
    try std.testing.expectEqual(@as(usize, h.NBTLS_ERROR_MAX - 1), nbtls_last_error(@ptrCast(&s), &buf, buf.len));
}

test "null session: MISUSE and no-ops (M5)" {
    var n: usize = 0;
    var b: [1]u8 = undefined;
    nbtls_free(null);
    const misuse: h.nbtls_status = h.NBTLS_MISUSE; // translate-c: constants are c_int, nbtls_status is c_uint
    try std.testing.expectEqual(misuse, nbtls_handshake(null));
    try std.testing.expectEqual(misuse, nbtls_read(null, &b, 1, &n));
    try std.testing.expectEqual(misuse, nbtls_write(null, &b, 1, &n));
    try std.testing.expectEqual(misuse, nbtls_shutdown(null));
    try std.testing.expectEqual(@as(u32, 0), nbtls_ktls(null));
}
