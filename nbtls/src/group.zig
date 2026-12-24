// SPDX-License-Identifier: BSD-2-Clause
//! G1/G2 (CONTRACT.md): the negotiated key exchange group as its IANA TLS
//! Supported Groups codepoint, and the registry's name for it. Shared by the
//! socket part (nbtls_group) and the QUIC part (nbtls_quic_group).

const sys = @cImport(@cInclude("nbtls_sys.h"));

/// A22: OpenSSL reports a NID for the groups it has one for; these are all
/// such TLS groups (TLS 1.3 and TLS 1.2), with their codepoints.
fn fromNid(nid: c_int) u16 {
    const table = [_]struct { c_int, u16 }{
        .{ sys.NBTLS_SYS_NID_X9_62_prime256v1, 23 },     .{ sys.NBTLS_SYS_NID_secp384r1, 24 },            .{ sys.NBTLS_SYS_NID_secp521r1, 25 },
        .{ sys.NBTLS_SYS_NID_brainpoolP256r1, 26 },      .{ sys.NBTLS_SYS_NID_brainpoolP384r1, 27 },      .{ sys.NBTLS_SYS_NID_brainpoolP512r1, 28 },
        .{ sys.NBTLS_SYS_NID_X25519, 29 },               .{ sys.NBTLS_SYS_NID_X448, 30 },                 .{ sys.NBTLS_SYS_NID_brainpoolP256r1tls13, 31 },
        .{ sys.NBTLS_SYS_NID_brainpoolP384r1tls13, 32 }, .{ sys.NBTLS_SYS_NID_brainpoolP512r1tls13, 33 }, .{ sys.NBTLS_SYS_NID_ffdhe2048, 256 },
        .{ sys.NBTLS_SYS_NID_ffdhe3072, 257 },           .{ sys.NBTLS_SYS_NID_ffdhe4096, 258 },           .{ sys.NBTLS_SYS_NID_ffdhe6144, 259 },
        .{ sys.NBTLS_SYS_NID_ffdhe8192, 260 },
    };
    for (table) |e| if (e[0] == nid) return e[1];
    return 0;
}

/// G1: codepoint of the group `ssl` negotiated, 0 if none (or one nbtls
/// cannot name). Read-only query.
pub fn ofSsl(ssl: *anyopaque) u16 {
    const v = sys.nbtls_sys_ssl_negotiated_group(@ptrCast(ssl));
    if (v <= 0) return 0;
    if (v & sys.NBTLS_SYS_TLSEXT_NID_UNKNOWN != 0) return @truncate(@as(c_uint, @bitCast(v)) & 0xffff);
    return fromNid(v);
}

/// G2: the IANA registry's name of `id`, or null for a codepoint nbtls does
/// not list. Static strings.
pub fn name(id: u16) ?[*:0]const u8 {
    return switch (id) {
        23 => "secp256r1",
        24 => "secp384r1",
        25 => "secp521r1",
        26 => "brainpoolP256r1",
        27 => "brainpoolP384r1",
        28 => "brainpoolP512r1",
        29 => "x25519",
        30 => "x448",
        31 => "brainpoolP256r1tls13",
        32 => "brainpoolP384r1tls13",
        33 => "brainpoolP512r1tls13",
        256 => "ffdhe2048",
        257 => "ffdhe3072",
        258 => "ffdhe4096",
        259 => "ffdhe6144",
        260 => "ffdhe8192",
        512 => "MLKEM512",
        513 => "MLKEM768",
        514 => "MLKEM1024",
        4587 => "SecP256r1MLKEM768",
        4588 => "X25519MLKEM768",
        4589 => "SecP384r1MLKEM1024",
        else => null,
    };
}
