// SPDX-License-Identifier: BSD-2-Clause
//! nbtls QUIC part (-Dquic): TLS 1.3 handshake through OpenSSL's third-party
//! QUIC API plus RFC 9001 packet protection. See ../CONTRACT-quic.md; property
//! IDs in comments refer to it. OpenSSL is reached only through
//! abi/nbtls_sys_quic.h (and abi/nbtls_sys.h).

const std = @import("std");
const h = @cImport(@cInclude("nbtls_quic.h"));
const sys = @cImport(@cInclude("nbtls_sys_quic.h"));

const Ssl = sys.nbtls_sys_ssl;
const St = h.nbtls_quic_status;
const alloc = std.heap.c_allocator;

fn st(v: c_int) St {
    return @intCast(v);
}
const OK = st(h.NBTLS_QUIC_OK);
const WANT_DATA = st(h.NBTLS_QUIC_WANT_DATA);
const ERROR = st(h.NBTLS_QUIC_ERROR);
const MISUSE = st(h.NBTLS_QUIC_MISUSE);
const AUTH_FAILED = st(h.NBTLS_QUIC_AUTH_FAILED);
const BUFFER_EXCEEDED = st(h.NBTLS_QUIC_BUFFER_EXCEEDED);
const SHORT_BUFFER = st(h.NBTLS_QUIC_SHORT_BUFFER);

const max_in: usize = h.NBTLS_QUIC_MAX_PENDING_IN;
const max_out: usize = h.NBTLS_QUIC_MAX_PENDING_OUT;

// ---- suites and key derivation (RFC 9001 §5) -------------------------------

const Suite = struct {
    id: u16,
    alg: c_int, // nbtls_sys_aead_* alg
    md: c_int, // nbtls_sys_hkdf_* md
    key_len: usize,
    hash_len: usize,
    name: []const u8,
    conf_limit: u64, // RFC 9001 §6.6
    integ_limit: u64,
};

/// QX1: the suites nbtls can protect packets with.
const suites = [_]Suite{
    .{ .id = 0x1301, .alg = 0, .md = 0, .key_len = 16, .hash_len = 32, .name = "TLS_AES_128_GCM_SHA256", .conf_limit = 1 << 23, .integ_limit = 1 << 52 },
    .{ .id = 0x1302, .alg = 1, .md = 1, .key_len = 32, .hash_len = 48, .name = "TLS_AES_256_GCM_SHA384", .conf_limit = 1 << 23, .integ_limit = 1 << 52 },
    .{ .id = 0x1303, .alg = 2, .md = 0, .key_len = 32, .hash_len = 32, .name = "TLS_CHACHA20_POLY1305_SHA256", .conf_limit = 1 << 62, .integ_limit = 1 << 36 },
};

fn suiteById(id: u16) ?*const Suite {
    for (&suites) |*s| if (s.id == id) return s;
    return null;
}

/// HKDF-Expand-Label(secret, label, "", out.len) (RFC 8446 §7.1).
fn expandLabel(md: c_int, secret: []const u8, comptime label: []const u8, out: []u8) bool {
    const full = "tls13 " ++ label;
    var info: [2 + 1 + full.len + 1]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = full.len;
    @memcpy(info[3..][0..full.len], full);
    info[3 + full.len] = 0; // empty context
    return sys.nbtls_sys_hkdf_expand(md, secret.ptr, secret.len, &info, info.len, out.ptr, out.len) == 1;
}

/// Packet protection material of one key: everything nbtls needs, nothing more.
const Material = struct {
    suite: *const Suite,
    key: [32]u8 = undefined,
    iv: [12]u8 = undefined,
    hp: [32]u8 = undefined,

    fn derive(suite: *const Suite, secret: []const u8) ?Material {
        var m: Material = .{ .suite = suite };
        if (!expandLabel(suite.md, secret, "quic key", m.key[0..suite.key_len]) or
            !expandLabel(suite.md, secret, "quic iv", &m.iv) or
            !expandLabel(suite.md, secret, "quic hp", m.hp[0..suite.key_len]))
        {
            m.wipe();
            return null;
        }
        return m;
    }

    fn wipe(m: *Material) void {
        sys.nbtls_sys_cleanse(&m.key, m.key.len);
        sys.nbtls_sys_cleanse(&m.iv, m.iv.len);
        sys.nbtls_sys_cleanse(&m.hp, m.hp.len);
    }

    /// RFC 9001 §5.3: the 62-bit packet number, left-padded, XORed into the IV.
    fn nonce(m: *const Material, pn: u64) [12]u8 {
        var n = m.iv;
        var pnb: [8]u8 = undefined;
        std.mem.writeInt(u64, &pnb, pn, .big);
        for (n[4..], pnb) |*a, b| a.* ^= b;
        return n;
    }

    fn seal(m: *const Material, pn: u64, hdr: []const u8, payload: []u8, tag: *[16]u8) bool {
        const n = m.nonce(pn);
        return sys.nbtls_sys_aead_seal(m.suite.alg, &m.key, &n, hdr.ptr, hdr.len, null, 0, payload.ptr, payload.len, tag) == 1;
    }

    /// 1 ok, 0 not authentic, -1 error
    fn open(m: *const Material, pn: u64, hdr: []const u8, ct: []u8, tag: *const [16]u8) c_int {
        const n = m.nonce(pn);
        return sys.nbtls_sys_aead_open(m.suite.alg, &m.key, &n, hdr.ptr, hdr.len, null, 0, ct.ptr, ct.len, tag);
    }

    /// RFC 9001 §5.4.3 / §5.4.4
    fn hpMask(m: *const Material, sample: *const [16]u8, mask: *[5]u8) bool {
        if (m.suite.alg == 2) {
            const zeros = [_]u8{0} ** 5;
            return sys.nbtls_sys_chacha20(&m.hp, sample, &zeros, mask, 5) == 1;
        }
        var block: [16]u8 = undefined;
        defer sys.nbtls_sys_cleanse(&block, block.len);
        if (sys.nbtls_sys_aes_ecb_block(&m.hp, m.suite.key_len, sample, &block) != 1) return false;
        mask.* = block[0..5].*;
        return true;
    }
};

const v1_salt = [_]u8{ 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a };

/// RFC 9001 §5.2: Initial material for one sender (client or server).
fn initialMaterial(dcid: []const u8, client: bool) ?Material {
    const suite = &suites[0]; // AES-128-GCM / SHA-256
    var initial: [32]u8 = undefined;
    var secret: [32]u8 = undefined;
    defer sys.nbtls_sys_cleanse(&initial, initial.len);
    defer sys.nbtls_sys_cleanse(&secret, secret.len);
    if (sys.nbtls_sys_hkdf_extract(0, &v1_salt, v1_salt.len, dcid.ptr, dcid.len, &initial, initial.len) != 1) return null;
    const ok = if (client) expandLabel(0, &initial, "client in", &secret) else expandLabel(0, &initial, "server in", &secret);
    if (!ok) return null;
    return Material.derive(suite, &secret);
}

// ---- keys inside a qsession (QK1–QK5) --------------------------------------

const Key = struct {
    id: u64,
    level: u32,
    dir: u32,
    gen: u32,
    m: Material,
    /// traffic secret, kept for APPLICATION keys only (key update, QK5)
    secret: [48]u8 = [_]u8{0} ** 48,
    secret_len: usize = 0,
    /// keyed OpenSSL contexts (key schedule set up once), owned by this key
    aead: ?*sys.nbtls_sys_aead = null,
    hpx: ?*sys.nbtls_sys_hp = null,

    /// Set up the keyed contexts. The packet key is then only in the AEAD
    /// context, so its bytes are wiped here; iv and hp stay (nonce, QK5).
    fn arm(k: *Key) bool {
        k.aead = sys.nbtls_sys_aead_new(k.m.suite.alg, &k.m.key, @intFromBool(k.dir == h.NBTLS_QUIC_DIR_WRITE)) orelse return false;
        k.hpx = sys.nbtls_sys_hp_new(k.m.suite.alg, &k.m.hp) orelse return false;
        sys.nbtls_sys_cleanse(&k.m.key, k.m.key.len);
        return true;
    }

    fn wipe(k: *Key) void {
        sys.nbtls_sys_aead_free(k.aead); // cleanses the key schedule
        sys.nbtls_sys_hp_free(k.hpx);
        k.aead = null;
        k.hpx = null;
        k.m.wipe();
        sys.nbtls_sys_cleanse(&k.secret, k.secret.len);
    }

    fn seal(k: *const Key, pn: u64, hdr: []const u8, payload: []u8, tag: *[16]u8) bool {
        const n = k.m.nonce(pn);
        return sys.nbtls_sys_aead_seal_ctx(k.aead, &n, hdr.ptr, hdr.len, payload.ptr, payload.len, tag) == 1;
    }

    /// 1 ok, 0 not authentic, -1 error
    fn open(k: *const Key, pn: u64, hdr: []const u8, ct: []u8, tag: *const [16]u8) c_int {
        const n = k.m.nonce(pn);
        return sys.nbtls_sys_aead_open_ctx(k.aead, &n, hdr.ptr, hdr.len, ct.ptr, ct.len, tag);
    }

    fn hpMask(k: *const Key, sample: *const [16]u8, mask: *[5]u8) bool {
        return sys.nbtls_sys_hp_mask(k.hpx, sample, mask) == 1;
    }
};

/// QK1: ids carry the qsession's number, so a foreign id is detected unless
/// 2^32 qsessions were created in between.
var next_session_no = std.atomic.Value(u32).init(1);
const max_serial: u32 = (1 << 28) - 1;

// ---- the link: what OpenSSL may still point to after nbtls_quic_free -------

/// Attached to the SSL as ex_data and freed with the SSL (last reference),
/// whoever frees it. OpenSSL's callbacks get this, not the qsession: after
/// nbtls_quic_free, `q` is null and every callback reports failure, while the
/// transport parameters and an outstanding record (OpenSSL holds pointers to
/// both, QA5 / QA6, QM2) stay valid until the SSL is gone.
const Link = struct {
    q: ?*Q = null,
    tp: ?[]u8 = null,
    rcd: ?[]u8 = null,
};

fn releaseLink(p: ?*anyopaque) callconv(.c) void {
    const l: *Link = @ptrCast(@alignCast(p orelse return));
    if (l.tp) |b| alloc.free(b);
    if (l.rcd) |b| alloc.free(b);
    alloc.destroy(l);
}

// ---- the qsession -----------------------------------------------------------

const Chunk = struct { level: u32, data: std.ArrayList(u8) = .empty, off: usize = 0 };

const Q = struct {
    ssl: *Ssl,
    link: *Link,
    session_no: u32,
    client: bool,
    serial: u32 = 0,
    state: enum { handshaking, established, failed } = .handshaking,
    started: bool = false,
    tp_set: bool = false,
    rlevel: u32 = h.NBTLS_QUIC_INITIAL,
    wlevel: u32 = h.NBTLS_QUIC_INITIAL,
    /// provided CRYPTO bytes not yet handed to OpenSSL (all at rlevel)
    inbuf: std.ArrayList(u8) = .empty,
    out: std.ArrayList(Chunk) = .empty,
    out_total: usize = 0,
    new_keys: std.ArrayList(u64) = .empty,
    // Key material lives in dedicated allocations. Growing or compacting
    // the pointer list must never leave an unwiped copy in retired storage.
    keys: std.ArrayList(*Key) = .empty,
    initial_ids: [2]u64 = .{ 0, 0 },
    peer_tp: ?[]u8 = null,
    alert: c_int = -1,
    /// nbtls's own reason for a failure raised inside a callback
    reason: ?[]const u8 = null,
    err_len: usize = 0,
    err_buf: [h.NBTLS_ERROR_MAX - 1]u8 = undefined,
    busy: std.atomic.Value(bool) = .init(false),

    /// QO2
    fn enter(p: ?*const h.nbtls_quic) ?*Q {
        const self: *Q = @ptrCast(@alignCast(@constCast(p) orelse return null));
        if (self.busy.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return null;
        return self;
    }
    fn leave(self: *Q) void {
        self.busy.store(false, .release);
    }

    fn isClient(self: *const Q) bool {
        return self.client;
    }

    fn newId(self: *Q, level: u32, dir: u32) ?u64 {
        if (self.serial >= max_serial) return null;
        self.serial += 1;
        return (@as(u64, self.session_no) << 32) | (@as(u64, self.serial) << 4) | (@as(u64, level) << 1) | dir;
    }

    fn find(self: *Q, id: u64) ?*Key {
        if (id == 0) return null;
        for (self.keys.items) |k| if (k.id == id) return k;
        return null;
    }

    // The input is an unarmed temporary. Wipe it on every exit, including
    // allocation failures; the dedicated allocation owns the keyed contexts.
    fn addKey(self: *Q, k: *Key) ?u64 {
        defer k.wipe();
        const id = self.newId(k.level, k.dir) orelse return null;
        const key = alloc.create(Key) catch return null;
        key.* = k.*;
        key.id = id;
        if (!key.arm()) {
            key.wipe();
            alloc.destroy(key);
            return null;
        }
        self.keys.append(alloc, key) catch {
            key.wipe();
            alloc.destroy(key);
            return null;
        };
        return id;
    }

    fn retire(self: *Q, id: u64) bool {
        for (self.keys.items, 0..) |k, i| {
            if (k.id != id) continue;
            _ = self.keys.swapRemove(i);
            k.wipe();
            alloc.destroy(k);
            return true;
        }
        return false;
    }

    fn setText(self: *Q, text: []const u8) void {
        const n = @min(text.len, self.err_buf.len);
        @memcpy(self.err_buf[0..n], text[0..n]);
        self.err_len = n;
    }

    /// QS5: FAILED is sticky. Reason: nbtls's own, else OpenSSL's queue.
    fn fail(self: *Q, fallback: []const u8) St {
        self.state = .failed;
        if (self.reason) |r| {
            self.setText(r);
        } else {
            const e = sys.nbtls_sys_err_peek();
            if (e != 0) {
                var tmp: [h.NBTLS_ERROR_MAX]u8 = undefined;
                const n = @min(sys.nbtls_sys_err_string(e, &tmp, tmp.len), self.err_buf.len);
                self.setText(tmp[0..n]);
            } else self.setText(fallback);
        }
        return ERROR;
    }

    fn destroy(self: *Q) void {
        for (self.keys.items) |k| {
            k.wipe();
            alloc.destroy(k);
        }
        self.keys.deinit(alloc);
        sys.nbtls_sys_cleanse(self.inbuf.items.ptr, self.inbuf.items.len);
        self.inbuf.deinit(alloc);
        for (self.out.items) |*c| c.data.deinit(alloc);
        self.out.deinit(alloc);
        self.new_keys.deinit(alloc);
        if (self.peer_tp) |b| alloc.free(b);
        alloc.destroy(self);
    }
};

// ---- OpenSSL callbacks (all run inside a drive call, QS1) -------------------

fn linkOf(arg: ?*anyopaque) *Link {
    return @ptrCast(@alignCast(arg.?));
}

fn cbSend(_: ?*Ssl, buf: [*c]const u8, len: usize, consumed: [*c]usize, arg: ?*anyopaque) callconv(.c) c_int {
    const q = linkOf(arg).q orelse return 0;
    if (q.out_total + len > max_out) { // QM3
        q.reason = "outgoing CRYPTO data over NBTLS_QUIC_MAX_PENDING_OUT";
        return 0;
    }
    const data = buf[0..len];
    const n = q.out.items.len;
    if (n == 0 or q.out.items[n - 1].level != q.wlevel) {
        q.out.append(alloc, .{ .level = q.wlevel }) catch return 0;
    }
    q.out.items[q.out.items.len - 1].data.appendSlice(alloc, data) catch return 0;
    q.out_total += len;
    consumed.* = len;
    return 1;
}

fn cbRecv(_: ?*Ssl, buf: [*c][*c]const u8, len: [*c]usize, arg: ?*anyopaque) callconv(.c) c_int {
    const l = linkOf(arg);
    const q = l.q orelse return 0;
    if (l.rcd != null) return 0; // QA6: one record at a time
    if (q.inbuf.items.len == 0) { // QA1: "nothing yet" -> WANT_READ
        buf.* = null;
        len.* = 0;
        return 1;
    }
    // QM2: the record lives in its own allocation, owned by the link, so later
    // provides never move it and it outlives the qsession if need be.
    const rcd = alloc.dupe(u8, q.inbuf.items) catch return 0;
    sys.nbtls_sys_cleanse(q.inbuf.items.ptr, q.inbuf.items.len);
    q.inbuf.clearRetainingCapacity();
    l.rcd = rcd;
    buf.* = rcd.ptr;
    len.* = rcd.len;
    return 1;
}

fn cbRelease(_: ?*Ssl, len: usize, arg: ?*anyopaque) callconv(.c) c_int {
    const l = linkOf(arg);
    const rcd = l.rcd orelse return 0;
    if (rcd.len != len) return 0;
    sys.nbtls_sys_cleanse(rcd.ptr, rcd.len);
    alloc.free(rcd);
    l.rcd = null;
    return 1;
}

fn cbYield(s: ?*Ssl, level: u32, direction: c_int, secret: [*c]const u8, len: usize, arg: ?*anyopaque) callconv(.c) c_int {
    const q = linkOf(arg).q orelse return 0;
    if (level != h.NBTLS_QUIC_HANDSHAKE and level != h.NBTLS_QUIC_APPLICATION) { // QS6: no EARLY
        q.reason = "unexpected encryption level from OpenSSL";
        return 0;
    }
    const suite = suiteById(sys.nbtls_sys_ssl_pending_suite(s)) orelse { // QA3
        q.reason = "negotiated suite cannot protect QUIC packets";
        return 0;
    };
    if (len != suite.hash_len) {
        q.reason = "secret length does not match the suite";
        return 0;
    }
    const sec = secret[0..len];
    var k: Key = .{ .id = 0, .level = level, .dir = if (direction == 1) h.NBTLS_QUIC_DIR_WRITE else h.NBTLS_QUIC_DIR_READ, .gen = 0, .m = Material.derive(suite, sec) orelse return 0 };
    if (level == h.NBTLS_QUIC_APPLICATION) { // QK5 needs it; QM4: wiped with the key
        @memcpy(k.secret[0..len], sec);
        k.secret_len = len;
    }
    const id = q.addKey(&k) orelse return 0;
    q.new_keys.append(alloc, id) catch {
        _ = q.retire(id);
        return 0;
    };
    if (direction == 1) q.wlevel = level else q.rlevel = level;
    return 1;
}

fn cbParams(_: ?*Ssl, params: [*c]const u8, len: usize, arg: ?*anyopaque) callconv(.c) c_int {
    const q = linkOf(arg).q orelse return 0;
    if (params == null and len != 0) return 0;
    const data = if (len == 0) &[_]u8{} else params[0..len];
    const copy = alloc.dupe(u8, data) catch return 0;
    if (q.peer_tp) |old| alloc.free(old);
    q.peer_tp = copy;
    return 1;
}

fn cbAlert(_: ?*Ssl, code: u8, arg: ?*anyopaque) callconv(.c) c_int {
    const q = linkOf(arg).q orelse return 0;
    q.alert = code;
    return 1;
}

// ---- exported API -------------------------------------------------------------

export fn nbtls_quic_abi_version() u32 {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    return h.NBTLS_QUIC_ABI_VERSION;
}

export fn nbtls_quic_new(ssl_in: ?*h.struct_ssl_st, role: h.nbtls_role, flags: u32) ?*h.nbtls_quic {
    defer sys.nbtls_sys_err_clear();
    const ssl: *Ssl = @ptrCast(ssl_in orelse return null);
    // QM1: every precondition before any change
    if (role != h.NBTLS_ROLE_SERVER and role != h.NBTLS_ROLE_CLIENT) return null;
    if (flags != 0) return null;
    if (sys.nbtls_sys_ssl_is_tls(ssl) != 1) return null;
    if (sys.nbtls_sys_ssl_has_bio(ssl) != 0) return null;
    if (sys.nbtls_sys_ssl_in_before(ssl) != 1) return null;
    // QX1: the caller's TLS 1.3 suites, filtered, order kept
    var ids: [128]u16 = undefined;
    const total = sys.nbtls_sys_ssl_cipher_ids(ssl, &ids, ids.len);
    var list_buf: [128]u8 = undefined;
    var list: std.ArrayList(u8) = .initBuffer(&list_buf);
    for (ids[0..@min(total, ids.len)]) |id| {
        const s = suiteById(id) orelse continue;
        if (list.items.len > 0) list.appendAssumeCapacity(':');
        list.appendSliceAssumeCapacity(s.name);
    }
    if (list.items.len == 0) return null;
    list.appendAssumeCapacity(0);

    const link = alloc.create(Link) catch return null;
    link.* = .{};
    const q = alloc.create(Q) catch {
        alloc.destroy(link);
        return null;
    };
    if (sys.nbtls_sys_ssl_up_ref(ssl) != 1) {
        alloc.destroy(q);
        alloc.destroy(link);
        return null;
    }
    // From here on OpenSSL may fail after a change: the SSL is to be discarded (QM1).
    sys.nbtls_sys_ssl_set_role(ssl, @intFromBool(role == h.NBTLS_ROLE_CLIENT)); // before the callbacks (QA12)
    if (sys.nbtls_sys_ssl_set_ciphersuites(ssl, @ptrCast(list.items.ptr)) != 1 or
        sys.nbtls_sys_ssl_attach(ssl, link, releaseLink) != 1)
    {
        sys.nbtls_sys_ssl_free(ssl);
        alloc.destroy(q);
        alloc.destroy(link);
        return null;
    }
    // the link now belongs to the SSL (freed with it)
    if (sys.nbtls_sys_ssl_set_quic_tls_cbs(ssl, cbSend, cbRecv, cbRelease, cbYield, cbParams, cbAlert, link) != 1) {
        sys.nbtls_sys_ssl_free(ssl);
        alloc.destroy(q);
        return null;
    }
    q.* = .{ .ssl = ssl, .link = link, .client = role == h.NBTLS_ROLE_CLIENT, .session_no = next_session_no.fetchAdd(1, .monotonic) };
    link.q = q;
    return @ptrCast(q);
}

export fn nbtls_quic_free(p: ?*h.nbtls_quic) void {
    defer sys.nbtls_sys_err_clear();
    const self: *Q = @ptrCast(@alignCast(p orelse return));
    if (self.busy.cmpxchgStrong(false, true, .acquire, .monotonic) != null) @panic("nbtls_quic_free on a qsession in use (QO2)");
    self.link.q = null; // callbacks fail from now on; the link lives as long as the SSL
    const ssl = self.ssl;
    self.destroy();
    sys.nbtls_sys_ssl_free(ssl); // may free the link (last reference)
}

export fn nbtls_quic_set_transport_params(p: ?*h.nbtls_quic, params: [*c]const u8, len: usize) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (self.started) return MISUSE; // QO3
    if (params == null and len != 0) return MISUSE;
    const copy = alloc.alloc(u8, len) catch return ERROR;
    if (len > 0) @memcpy(copy, params[0..len]);
    if (sys.nbtls_sys_ssl_set_quic_transport_params(self.ssl, copy.ptr, copy.len) != 1) {
        alloc.free(copy);
        return ERROR;
    }
    // OpenSSL now points to `copy` (QA5); the previous copy is no longer referenced
    if (self.link.tp) |old| alloc.free(old);
    self.link.tp = copy;
    self.tp_set = true;
    return OK;
}

export fn nbtls_quic_set_initial(p: ?*h.nbtls_quic, version: u32, dcid: [*c]const u8, dcid_len: usize, tx: [*c]h.nbtls_quic_key_id, rx: [*c]h.nbtls_quic_key_id) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (version != h.NBTLS_QUIC_V1 or dcid_len > 20 or (dcid == null and dcid_len != 0) or tx == null or rx == null) return MISUSE;
    const d = if (dcid_len == 0) &[_]u8{} else dcid[0..dcid_len];
    var ours: Key = .{ .id = 0, .level = h.NBTLS_QUIC_INITIAL, .dir = h.NBTLS_QUIC_DIR_WRITE, .gen = 0, .m = initialMaterial(d, self.isClient()) orelse return ERROR };
    var theirs: Key = .{ .id = 0, .level = h.NBTLS_QUIC_INITIAL, .dir = h.NBTLS_QUIC_DIR_READ, .gen = 0, .m = initialMaterial(d, !self.isClient()) orelse {
        ours.wipe();
        return ERROR;
    } };
    const t = self.addKey(&ours) orelse {
        theirs.wipe();
        return ERROR;
    };
    const r = self.addKey(&theirs) orelse {
        _ = self.retire(t);
        return ERROR;
    };
    for (self.initial_ids) |old| if (old != 0) {
        _ = self.retire(old); // QK6: after Retry the previous Initial keys go
    };
    self.initial_ids = .{ t, r };
    tx.* = t;
    rx.* = r;
    return OK;
}

export fn nbtls_quic_provide(p: ?*h.nbtls_quic, level: u32, buf: [*c]const u8, len: usize) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (self.state == .failed) return ERROR;
    if (buf == null and len != 0) return MISUSE;
    if (level != self.rlevel) return MISUSE; // QS3
    const held = if (self.link.rcd) |r| r.len else 0;
    if (self.inbuf.items.len + held + len > max_in) return BUFFER_EXCEEDED; // QM3
    if (len > 0) self.inbuf.appendSlice(alloc, buf[0..len]) catch return ERROR;
    return OK;
}

fn readPostHandshake(self: *Q) St {
    if (self.inbuf.items.len == 0) return OK;
    var n: usize = 0;
    var dummy: [1]u8 = undefined;
    const r = sys.nbtls_sys_ssl_read_ex(self.ssl, &dummy, 0, &n); // QA8
    if (r == 1) return OK;
    if (sys.nbtls_sys_ssl_get_error(self.ssl, r) == sys.NBTLS_SYS_SSL_ERROR_WANT_READ) return OK;
    return self.fail("post-handshake processing failed");
}

export fn nbtls_quic_handshake(p: ?*h.nbtls_quic) St {
    defer sys.nbtls_sys_err_clear(); // QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    switch (self.state) {
        .failed => return ERROR, // QS5
        .established => {
            sys.nbtls_sys_err_clear();
            return readPostHandshake(self); // QS4
        },
        .handshaking => {},
    }
    if (!self.tp_set) return MISUSE; // QO3
    self.started = true;
    sys.nbtls_sys_err_clear();
    const r = sys.nbtls_sys_ssl_do_handshake(self.ssl);
    if (r == 1) {
        self.state = .established;
        return readPostHandshake(self);
    }
    const e = sys.nbtls_sys_ssl_get_error(self.ssl, r);
    if (e == sys.NBTLS_SYS_SSL_ERROR_WANT_READ and self.reason == null) return WANT_DATA; // QA1
    return self.fail("handshake failed");
}

export fn nbtls_quic_take_key(p: ?*h.nbtls_quic, id: [*c]h.nbtls_quic_key_id) St {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (id == null) return MISUSE;
    if (self.new_keys.items.len == 0) {
        id.* = 0;
        return OK;
    }
    id.* = self.new_keys.orderedRemove(0);
    return OK;
}

export fn nbtls_quic_take_crypto(p: ?*h.nbtls_quic, level: [*c]u32, buf: [*c]u8, len: usize, out_n: [*c]usize) St {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (level == null or out_n == null or (buf == null and len != 0)) return MISUSE;
    if (self.new_keys.items.len != 0) return MISUSE; // QS2: keys first
    if (self.out.items.len == 0) {
        out_n.* = 0;
        return OK;
    }
    const c = &self.out.items[0];
    const avail = c.data.items.len - c.off;
    if (len == 0) {
        out_n.* = avail;
        return SHORT_BUFFER;
    }
    const n = @min(avail, len);
    @memcpy(buf[0..n], c.data.items[c.off..][0..n]);
    level.* = c.level;
    out_n.* = n;
    c.off += n;
    self.out_total -= n;
    if (c.off == c.data.items.len) {
        c.data.deinit(alloc);
        _ = self.out.orderedRemove(0);
    }
    return OK;
}

export fn nbtls_quic_peer_transport_params(p: ?*h.nbtls_quic, buf: [*c]u8, len: usize, out_n: [*c]usize) St {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (out_n == null or (buf == null and len != 0)) return MISUSE;
    const tp = self.peer_tp orelse return WANT_DATA; // QS7
    out_n.* = tp.len;
    if (len < tp.len) return SHORT_BUFFER;
    if (tp.len != 0) @memcpy(buf[0..tp.len], tp);
    return OK;
}

export fn nbtls_quic_alert(p: ?*const h.nbtls_quic) c_int {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return -1;
    defer self.leave();
    return self.alert;
}

/// QG1 = G1 on the qsession's SSL; 0 while another call is in progress.
export fn nbtls_quic_group(p: ?*const h.nbtls_quic) u16 {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return 0;
    defer self.leave();
    return @import("group.zig").ofSsl(@ptrCast(self.ssl));
}

export fn nbtls_quic_last_error(p: ?*const h.nbtls_quic, buf: [*c]u8, len: usize) usize {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse {
        if (buf != null and len > 0) buf[0] = 0;
        return 0;
    };
    defer self.leave();
    if (buf == null or len == 0) return 0;
    const n = @min(self.err_len, len - 1);
    @memcpy(buf[0..n], self.err_buf[0..n]);
    buf[n] = 0;
    return n;
}

export fn nbtls_quic_seal(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id, pn: u64, hdr: [*c]const u8, hdr_len: usize, payload: [*c]u8, len: usize, tag: [*c]u8) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    const k = self.find(id) orelse return MISUSE; // QK3
    if (k.dir != h.NBTLS_QUIC_DIR_WRITE or tag == null or (hdr == null and hdr_len != 0) or (payload == null and len != 0) or pn >= (1 << 62)) return MISUSE;
    const hs = if (hdr_len == 0) &[_]u8{} else hdr[0..hdr_len];
    const ps = if (len == 0) &[_]u8{} else payload[0..len];
    return if (k.seal(pn, hs, @constCast(ps), tag[0..16])) OK else ERROR;
}

export fn nbtls_quic_open(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id, pn: u64, hdr: [*c]const u8, hdr_len: usize, buf: [*c]u8, len: usize, out_len: [*c]usize) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    const k = self.find(id) orelse return MISUSE; // QK3
    if (k.dir != h.NBTLS_QUIC_DIR_READ or out_len == null or buf == null or len < 16 or (hdr == null and hdr_len != 0) or pn >= (1 << 62)) return MISUSE;
    const hs = if (hdr_len == 0) &[_]u8{} else hdr[0..hdr_len];
    const ct = buf[0 .. len - 16];
    const tag: *const [16]u8 = buf[len - 16 ..][0..16];
    switch (k.open(pn, hs, ct, tag)) {
        1 => {
            out_len.* = len - 16;
            return OK;
        },
        0 => return AUTH_FAILED, // QK2: the key stays usable
        else => return ERROR,
    }
}

export fn nbtls_quic_hp_mask(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id, sample: [*c]const u8, mask: [*c]u8) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    const k = self.find(id) orelse return MISUSE;
    if (sample == null or mask == null) return MISUSE;
    return if (k.hpMask(sample[0..16], mask[0..5])) OK else ERROR;
}

export fn nbtls_quic_get_key_info(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id, info: [*c]h.nbtls_quic_key_info) St {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    const k = self.find(id) orelse return MISUSE;
    if (info == null) return MISUSE;
    info.* = .{
        .suite = k.m.suite.id,
        .level = k.level,
        .direction = k.dir,
        .generation = k.gen,
        .tag_len = 16,
        .confidentiality_limit = k.m.suite.conf_limit,
        .integrity_limit = k.m.suite.integ_limit,
    };
    return OK;
}

export fn nbtls_quic_retire(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id) St {
    defer sys.nbtls_sys_err_clear(); // M6 / QM6
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    if (!self.retire(id)) return MISUSE; // QK4
    for (&self.initial_ids) |*i| if (i.* == id) {
        i.* = 0;
    };
    return OK;
}

export fn nbtls_quic_key_update(p: ?*h.nbtls_quic, id: h.nbtls_quic_key_id, next: [*c]h.nbtls_quic_key_id) St {
    defer sys.nbtls_sys_err_clear();
    const self = Q.enter(p) orelse return MISUSE;
    defer self.leave();
    const k = self.find(id) orelse return MISUSE;
    if (next == null or k.level != h.NBTLS_QUIC_APPLICATION or k.secret_len == 0) return MISUSE;
    const suite = k.m.suite;
    var nk: Key = .{ .id = 0, .level = k.level, .dir = k.dir, .gen = k.gen + 1, .m = .{ .suite = suite } };
    // QK5: next secret via "quic ku"; packet key and IV from it; header protection unchanged
    if (!expandLabel(suite.md, k.secret[0..k.secret_len], "quic ku", nk.secret[0..k.secret_len])) {
        nk.wipe();
        return ERROR;
    }
    nk.secret_len = k.secret_len;
    var m = Material.derive(suite, nk.secret[0..nk.secret_len]) orelse {
        nk.wipe();
        return ERROR;
    };
    m.hp = k.m.hp;
    nk.m = m;
    m.wipe();
    next.* = self.addKey(&nk) orelse return ERROR;
    return OK;
}

// ---- standalone (QK6): nothing allocated ------------------------------------

fn varint(b: []const u8, off: *usize) ?u64 {
    if (off.* >= b.len) return null;
    const n = @as(usize, 1) << @intCast(b[off.*] >> 6);
    if (off.* + n > b.len) return null;
    var v: u64 = b[off.*] & 0x3f;
    for (b[off.* + 1 .. off.* + n]) |x| v = (v << 8) | x;
    off.* += n;
    return v;
}

export fn nbtls_quic_initial_open(version: u32, dcid: [*c]const u8, dcid_len: usize, sender: h.nbtls_role, pkt: [*c]u8, len: usize, out: [*c]h.nbtls_quic_initial_info) St {
    defer sys.nbtls_sys_err_clear();
    if (version != h.NBTLS_QUIC_V1 or pkt == null or out == null or dcid_len > 20) return MISUSE;
    if (sender != h.NBTLS_ROLE_SERVER and sender != h.NBTLS_ROLE_CLIENT) return MISUSE;
    const b = pkt[0..len];
    if (len < 7 or b[0] & 0x80 == 0 or (b[0] >> 4) & 3 != 0) return MISUSE; // long header, type Initial
    if (std.mem.readInt(u32, b[1..5], .big) != version) return MISUSE;
    var off: usize = 5;
    const dcil = b[off];
    off += 1;
    if (dcil > 20 or off + dcil >= len) return MISUSE;
    const pdcid = b[off..][0..dcil];
    off += dcil;
    const scil = b[off];
    off += 1;
    if (scil > 20 or off + scil > len) return MISUSE;
    off += scil;
    const token_len = varint(b, &off) orelse return MISUSE;
    if (token_len > len - off) return MISUSE;
    off += @intCast(token_len);
    const length = varint(b, &off) orelse return MISUSE;
    if (length > len - off) return MISUSE;
    const pn_off = off;
    const packet_len = pn_off + @as(usize, @intCast(length));
    if (pn_off + 4 + 16 > packet_len) return MISUSE; // sample must fit
    const key_dcid = if (dcid != null) dcid[0..dcid_len] else pdcid;
    var m = initialMaterial(key_dcid, sender == h.NBTLS_ROLE_CLIENT) orelse return ERROR;
    defer m.wipe();
    var mask: [5]u8 = undefined;
    if (!m.hpMask(b[pn_off + 4 ..][0..16], &mask)) return ERROR;
    b[0] ^= mask[0] & 0x0f;
    const pn_len: usize = (b[0] & 3) + 1;
    var pn: u64 = 0;
    for (0..pn_len) |i| {
        b[pn_off + i] ^= mask[1 + i];
        pn = (pn << 8) | b[pn_off + i];
    }
    const payload_off = pn_off + pn_len;
    if (packet_len - payload_off < 16) return MISUSE;
    const ct = b[payload_off .. packet_len - 16];
    const tag: *const [16]u8 = b[packet_len - 16 ..][0..16];
    switch (m.open(pn, b[0..payload_off], ct, tag)) {
        1 => {},
        0 => return AUTH_FAILED,
        else => return ERROR,
    }
    out.* = .{ .packet_len = packet_len, .payload_off = payload_off, .payload_len = ct.len, .pn = pn, .pn_len = pn_len };
    return OK;
}

/// QK7: Initial material for a standalone call; null = MISUSE (bad arguments).
fn standaloneInitial(version: u32, dcid: [*c]const u8, dcid_len: usize, sender: h.nbtls_role) ?Material {
    if (version != h.NBTLS_QUIC_V1 or dcid_len > 20 or (dcid == null and dcid_len != 0)) return null;
    if (sender != h.NBTLS_ROLE_SERVER and sender != h.NBTLS_ROLE_CLIENT) return null;
    const d = if (dcid_len == 0) &[_]u8{} else dcid[0..dcid_len];
    return initialMaterial(d, sender == h.NBTLS_ROLE_CLIENT);
}

export fn nbtls_quic_initial_seal(version: u32, dcid: [*c]const u8, dcid_len: usize, sender: h.nbtls_role, pn: u64, hdr: [*c]const u8, hdr_len: usize, payload: [*c]u8, len: usize, tag: [*c]u8) St {
    defer sys.nbtls_sys_err_clear();
    if (tag == null or (hdr == null and hdr_len != 0) or (payload == null and len != 0) or pn >= (1 << 62)) return MISUSE;
    var m = standaloneInitial(version, dcid, dcid_len, sender) orelse return MISUSE;
    defer m.wipe();
    const hs = if (hdr_len == 0) &[_]u8{} else hdr[0..hdr_len];
    const ps = if (len == 0) &[_]u8{} else payload[0..len];
    return if (m.seal(pn, hs, @constCast(ps), tag[0..16])) OK else ERROR;
}

export fn nbtls_quic_initial_open_payload(version: u32, dcid: [*c]const u8, dcid_len: usize, sender: h.nbtls_role, pn: u64, hdr: [*c]const u8, hdr_len: usize, buf: [*c]u8, len: usize, out_len: [*c]usize) St {
    defer sys.nbtls_sys_err_clear();
    if (out_len == null or buf == null or len < 16 or (hdr == null and hdr_len != 0) or pn >= (1 << 62)) return MISUSE;
    var m = standaloneInitial(version, dcid, dcid_len, sender) orelse return MISUSE;
    defer m.wipe();
    const hs = if (hdr_len == 0) &[_]u8{} else hdr[0..hdr_len];
    switch (m.open(pn, hs, buf[0 .. len - 16], buf[len - 16 ..][0..16])) {
        1 => {
            out_len.* = len - 16;
            return OK;
        },
        0 => return AUTH_FAILED,
        else => return ERROR,
    }
}

export fn nbtls_quic_initial_hp_mask(version: u32, dcid: [*c]const u8, dcid_len: usize, sender: h.nbtls_role, sample: [*c]const u8, mask: [*c]u8) St {
    defer sys.nbtls_sys_err_clear();
    if (sample == null or mask == null) return MISUSE;
    var m = standaloneInitial(version, dcid, dcid_len, sender) orelse return MISUSE;
    defer m.wipe();
    return if (m.hpMask(sample[0..16], mask[0..5])) OK else ERROR;
}

const retry_key_v1 = [_]u8{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e };
const retry_nonce_v1 = [_]u8{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb };

fn retryTag(odcid: []const u8, pkt: []const u8, tag: *[16]u8) bool {
    // RFC 9001 §5.8: AEAD over an empty plaintext, AAD = ODCID Length || ODCID || Retry packet without tag
    var prefix: [21]u8 = undefined;
    prefix[0] = @intCast(odcid.len);
    @memcpy(prefix[1..][0..odcid.len], odcid);
    var empty: [0]u8 = .{};
    return sys.nbtls_sys_aead_seal(0, &retry_key_v1, &retry_nonce_v1, &prefix, 1 + odcid.len, pkt.ptr, pkt.len, &empty, 0, tag) == 1;
}

export fn nbtls_quic_retry_tag(version: u32, odcid: [*c]const u8, odcid_len: usize, pkt: [*c]const u8, len: usize, tag16: [*c]u8) St {
    defer sys.nbtls_sys_err_clear();
    if (version != h.NBTLS_QUIC_V1 or odcid_len > 20 or (odcid == null and odcid_len != 0) or pkt == null or tag16 == null) return MISUSE;
    const o = if (odcid_len == 0) &[_]u8{} else odcid[0..odcid_len];
    return if (retryTag(o, pkt[0..len], tag16[0..16])) OK else ERROR;
}

export fn nbtls_quic_retry_verify(version: u32, odcid: [*c]const u8, odcid_len: usize, pkt: [*c]const u8, len: usize) St {
    defer sys.nbtls_sys_err_clear();
    if (version != h.NBTLS_QUIC_V1 or odcid_len > 20 or (odcid == null and odcid_len != 0) or pkt == null or len < 16) return MISUSE;
    const o = if (odcid_len == 0) &[_]u8{} else odcid[0..odcid_len];
    var t: [16]u8 = undefined;
    if (!retryTag(o, pkt[0 .. len - 16], &t)) return ERROR;
    return if (sys.nbtls_sys_memeq_ct(&t, pkt + (len - 16), 16) == 1) OK else AUTH_FAILED;
}

// ---- helpers and checks -----------------------------------------------------

// The exported functions must have exactly the types declared in nbtls_quic.h.
comptime {
    for (.{
        .{ nbtls_quic_abi_version, h.nbtls_quic_abi_version },         .{ nbtls_quic_group, h.nbtls_quic_group },                                 .{ nbtls_quic_new, h.nbtls_quic_new },
        .{ nbtls_quic_free, h.nbtls_quic_free },                       .{ nbtls_quic_set_transport_params, h.nbtls_quic_set_transport_params },   .{ nbtls_quic_set_initial, h.nbtls_quic_set_initial },
        .{ nbtls_quic_provide, h.nbtls_quic_provide },                 .{ nbtls_quic_handshake, h.nbtls_quic_handshake },                         .{ nbtls_quic_take_key, h.nbtls_quic_take_key },
        .{ nbtls_quic_take_crypto, h.nbtls_quic_take_crypto },         .{ nbtls_quic_peer_transport_params, h.nbtls_quic_peer_transport_params }, .{ nbtls_quic_alert, h.nbtls_quic_alert },
        .{ nbtls_quic_last_error, h.nbtls_quic_last_error },           .{ nbtls_quic_seal, h.nbtls_quic_seal },                                   .{ nbtls_quic_open, h.nbtls_quic_open },
        .{ nbtls_quic_hp_mask, h.nbtls_quic_hp_mask },                 .{ nbtls_quic_get_key_info, h.nbtls_quic_get_key_info },                   .{ nbtls_quic_retire, h.nbtls_quic_retire },
        .{ nbtls_quic_key_update, h.nbtls_quic_key_update },           .{ nbtls_quic_initial_open, h.nbtls_quic_initial_open },                   .{ nbtls_quic_retry_tag, h.nbtls_quic_retry_tag },
        .{ nbtls_quic_retry_verify, h.nbtls_quic_retry_verify },       .{ nbtls_quic_initial_seal, h.nbtls_quic_initial_seal },                   .{ nbtls_quic_initial_open_payload, h.nbtls_quic_initial_open_payload },
        .{ nbtls_quic_initial_hp_mask, h.nbtls_quic_initial_hp_mask },
    }) |pair| {
        const Impl = @typeInfo(@TypeOf(pair[0])).@"fn";
        const Decl = @typeInfo(@TypeOf(pair[1])).@"fn";
        if (Impl.return_type != Decl.return_type or Impl.params.len != Decl.params.len)
            @compileError("signature differs from nbtls_quic.h");
        for (Impl.params, Decl.params) |a, b| {
            if (a.type != b.type) @compileError("parameter type differs from nbtls_quic.h");
        }
    }
}

// ---- RFC 9001 Appendix A vectors (unit) --------------------------------------

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "A.1 Initial keys (QK6)" {
    const dcid = hex("8394c8f03e515708");
    const c = initialMaterial(&dcid, true).?;
    try std.testing.expectEqualSlices(u8, &hex("1f369613dd76d5467730efcbe3b1a22d"), c.key[0..16]);
    try std.testing.expectEqualSlices(u8, &hex("fa044b2f42a3fd3b46fb255c"), &c.iv);
    try std.testing.expectEqualSlices(u8, &hex("9f50449e04a0e810283a1e9933adedd2"), c.hp[0..16]);
    const s = initialMaterial(&dcid, false).?;
    try std.testing.expectEqualSlices(u8, &hex("cf3a5331653c364c88f0f379b6067e37"), s.key[0..16]);
    try std.testing.expectEqualSlices(u8, &hex("0ac1493ca1905853b0bba03e"), &s.iv);
    try std.testing.expectEqualSlices(u8, &hex("c206b8d9b9f0f37644430b490eeaa314"), s.hp[0..16]);
}

test "A.4 Retry integrity tag (QK6)" {
    const odcid = hex("8394c8f03e515708");
    const pkt = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    var tag: [16]u8 = undefined;
    try std.testing.expectEqual(OK, nbtls_quic_retry_tag(1, &odcid, odcid.len, &pkt, pkt.len - 16, &tag));
    try std.testing.expectEqualSlices(u8, pkt[pkt.len - 16 ..], &tag);
    try std.testing.expectEqual(OK, nbtls_quic_retry_verify(1, &odcid, odcid.len, &pkt, pkt.len));
    var bad = pkt;
    bad[5] ^= 1;
    try std.testing.expectEqual(AUTH_FAILED, nbtls_quic_retry_verify(1, &odcid, odcid.len, &bad, bad.len));
    try std.testing.expectEqual(MISUSE, nbtls_quic_retry_verify(2, &odcid, odcid.len, &pkt, pkt.len));
}

test "A.5 ChaCha20-Poly1305 short header, key update (QK2, QK4, QK5)" {
    const suite = suiteById(0x1303).?;
    const secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    const m = Material.derive(suite, &secret).?;
    try std.testing.expectEqualSlices(u8, &hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"), &m.key);
    try std.testing.expectEqualSlices(u8, &hex("e0459b3474bdd0e44a41c144"), &m.iv);
    try std.testing.expectEqualSlices(u8, &hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"), &m.hp);
    var ku: [32]u8 = undefined;
    try std.testing.expect(expandLabel(suite.md, &secret, "quic ku", &ku));
    try std.testing.expectEqualSlices(u8, &hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"), &ku);

    // packet 654360564, header 4200bff4, payload 01
    const pn: u64 = 654360564;
    var pkt: [21]u8 = undefined;
    pkt[0..4].* = hex("4200bff4");
    pkt[4] = 0x01;
    var tag: [16]u8 = undefined;
    try std.testing.expect(m.seal(pn, pkt[0..4], pkt[4..5], &tag));
    pkt[5..21].* = tag;
    var mask: [5]u8 = undefined;
    try std.testing.expect(m.hpMask(pkt[5..21], &mask));
    try std.testing.expectEqualSlices(u8, &hex("aefefe7d03"), &mask);
    pkt[0] ^= mask[0] & 0x1f;
    for (0..3) |i| pkt[1 + i] ^= mask[1 + i];
    try std.testing.expectEqualSlices(u8, &hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"), &pkt);

    // and back
    var hdr = hex("4200bff4");
    var ct = [_]u8{pkt[4]};
    try std.testing.expectEqual(@as(c_int, 1), m.open(pn, &hdr, &ct, pkt[5..21]));
    try std.testing.expectEqual(@as(u8, 0x01), ct[0]);
    hdr[3] ^= 1; // wrong AAD
    ct[0] = pkt[4];
    try std.testing.expectEqual(@as(c_int, 0), m.open(pn, &hdr, &ct, pkt[5..21]));
}

test "keyed contexts = one-shot primitives; usable after a forgery (QK2)" {
    const secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b9ac312a7f877468ebe69422748ad00a1");
    for (&suites) |*suite| {
        const m = Material.derive(suite, secret[0..suite.hash_len]).?;
        var w: Key = .{ .id = 1, .level = h.NBTLS_QUIC_APPLICATION, .dir = h.NBTLS_QUIC_DIR_WRITE, .gen = 0, .m = m };
        var r: Key = .{ .id = 2, .level = h.NBTLS_QUIC_APPLICATION, .dir = h.NBTLS_QUIC_DIR_READ, .gen = 0, .m = m };
        try std.testing.expect(w.arm());
        try std.testing.expect(r.arm());
        defer w.wipe();
        defer r.wipe();
        try std.testing.expect(std.mem.allEqual(u8, &w.m.key, 0)); // packet key only inside the context
        const hdr = hex("4300bff4aabb");
        for ([_]u64{ 0, 1, 654360564, (1 << 62) - 1 }) |pn| {
            for ([_]usize{ 0, 1, 17, 1200 }) |len| {
                var a: [1200]u8 = undefined;
                for (&a, 0..) |*x, i| x.* = @truncate(i *% 31 +% pn);
                var b = a;
                var ta: [16]u8 = undefined;
                var tb: [16]u8 = undefined;
                try std.testing.expect(m.seal(pn, &hdr, a[0..len], &ta));
                try std.testing.expect(w.seal(pn, &hdr, b[0..len], &tb));
                try std.testing.expectEqualSlices(u8, a[0..len], b[0..len]);
                try std.testing.expectEqualSlices(u8, &ta, &tb);
                // forgery, then the genuine packet with the same context
                var f = b;
                var tf = tb;
                tf[0] ^= 1;
                try std.testing.expectEqual(@as(c_int, 0), r.open(pn, &hdr, f[0..len], &tf));
                try std.testing.expectEqual(@as(c_int, 1), r.open(pn, &hdr, b[0..len], &tb));
                var plain: [1200]u8 = undefined;
                for (&plain, 0..) |*x, i| x.* = @truncate(i *% 31 +% pn);
                try std.testing.expectEqualSlices(u8, plain[0..len], b[0..len]);
                var ma: [5]u8 = undefined;
                var mb: [5]u8 = undefined;
                try std.testing.expect(m.hpMask(ta[0..16], &ma));
                try std.testing.expect(w.hpMask(ta[0..16], &mb));
                try std.testing.expectEqualSlices(u8, &ma, &mb);
            }
        }
    }
}

test "live key allocations do not move when other keys are retired (QM4)" {
    const q = try alloc.create(Q);
    q.* = .{ .ssl = undefined, .link = undefined, .session_no = 1, .client = true };
    defer q.destroy();
    var first: Key = .{ .id = 0, .level = h.NBTLS_QUIC_APPLICATION, .dir = h.NBTLS_QUIC_DIR_WRITE, .gen = 0, .m = initialMaterial("first", true) orelse return error.KeyDerivation };
    var second: Key = .{ .id = 0, .level = h.NBTLS_QUIC_APPLICATION, .dir = h.NBTLS_QUIC_DIR_READ, .gen = 0, .m = initialMaterial("second", false) orelse return error.KeyDerivation };
    const a = q.addKey(&first) orelse return error.KeyAllocation;
    const b = q.addKey(&second) orelse return error.KeyAllocation;
    const before = @intFromPtr(q.find(b).?);
    try std.testing.expect(q.retire(a));
    try std.testing.expectEqual(before, @intFromPtr(q.find(b).?));
    try std.testing.expect(std.mem.allEqual(u8, &first.m.hp, 0));
    try std.testing.expect(std.mem.allEqual(u8, &second.m.hp, 0));
}
