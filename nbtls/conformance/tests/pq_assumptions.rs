// SPDX-License-Identifier: BSD-2-Clause
//! A17–A19: what nbtls assumes about OpenSSL when certificates and signatures
//! are post-quantum sized (ML-DSA, SLH-DSA), checked against the real libssl.
//! No nbtls code is involved. Inputs for sizing the W2 spill; if one of these
//! fails, CONTRACT.md is wrong, not nbtls.
//!
//! Wire sizes are taken from OpenSSL's msg callback: SSL3_RT_HEADER (5 bytes,
//! the record header, whose length field gives the ciphertext size) and the
//! handshake messages (type + length).

mod common;

use std::cell::RefCell;
use std::ffi::{c_int, c_void};
use std::net::TcpStream;

use common::*;
use foreign_types::ForeignTypeRef;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslRef, SslVerifyMode, SslVersion,
};
use openssl_sys as ffi;

type MsgCb =
    unsafe extern "C" fn(c_int, c_int, c_int, *const c_void, usize, *mut ffi::SSL, *mut c_void);

extern "C" {
    fn SSL_set_msg_callback(ssl: *mut ffi::SSL, cb: Option<MsgCb>);
    fn SSL_set_post_handshake_auth(ssl: *mut ffi::SSL, val: c_int);
    fn SSL_verify_client_post_handshake(ssl: *mut ffi::SSL) -> c_int;
}

const SSL3_RT_HEADER: c_int = 0x100;
const SSL3_RT_HANDSHAKE: c_int = 22;
const MT_CERTIFICATE: u8 = 11;
const MT_COMPRESSED_CERTIFICATE: u8 = 25;
const MT_CERTIFICATE_VERIFY: u8 = 15;
const MT_FINISHED: u8 = 20;

/// What one thread's SSL wrote (or read), split by whether it happened inside
/// SSL_read.
#[derive(Default, Clone, Debug)]
struct Tap {
    in_read: bool,
    /// record bytes on the wire (header + ciphertext)
    wire_in_read: usize,
    wire_outside: usize,
    records_in_read: usize,
    /// handshake messages: (type, length incl. 4-byte header, inside SSL_read)
    msgs: Vec<(u8, usize, bool)>,
    /// direction recorded: 1 = written, 0 = read
    dir: c_int,
    /// counting started (the callback is installed before the handshake: the
    /// record layer takes it when it is created, so one installed later never
    /// sees SSL3_RT_HEADER)
    armed: bool,
}

thread_local! {
    static TAP: RefCell<Tap> = RefCell::new(Tap::default());
}

unsafe extern "C" fn tap_cb(
    write_p: c_int,
    _v: c_int,
    ct: c_int,
    buf: *const c_void,
    len: usize,
    _s: *mut ffi::SSL,
    _a: *mut c_void,
) {
    TAP.with(|t| {
        let mut t = t.borrow_mut();
        if write_p != t.dir || !t.armed {
            return;
        }
        let b = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        if ct == SSL3_RT_HEADER && len == 5 {
            let wire = 5 + ((b[3] as usize) << 8 | b[4] as usize);
            if t.in_read {
                t.wire_in_read += wire;
                t.records_in_read += 1;
            } else {
                t.wire_outside += wire;
            }
        } else if ct == SSL3_RT_HANDSHAKE && len >= 4 {
            let inr = t.in_read;
            t.msgs.push((b[0], len, inr));
        }
    });
}

/// Install the tap (before the handshake); counting starts with `arm`.
fn tap(ssl: &SslRef, dir: c_int) {
    TAP.with(|t| {
        *t.borrow_mut() = Tap {
            dir,
            ..Default::default()
        }
    });
    unsafe { SSL_set_msg_callback(ssl.as_ptr(), Some(tap_cb)) };
}

fn arm() {
    TAP.with(|t| t.borrow_mut().armed = true);
}

fn tap_take() -> Tap {
    TAP.with(|t| std::mem::take(&mut *t.borrow_mut()))
}

fn tap_in_read(on: bool) {
    TAP.with(|t| t.borrow_mut().in_read = on);
}

fn tls13(b: &mut SslContextBuilder) {
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
}

/// Server that asks for a client certificate after the handshake (PHA) and
/// accepts any; `max_cert_list` raised so the chain size is not the limit here.
fn pha_server_ctx() -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
    Chain::new("EC", "EC").install(&mut b);
    tls13(&mut b);
    b.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::from_bits_retain(SSL_VERIFY_POST_HANDSHAKE),
        |_, _| true,
    );
    set_max_cert_list(&mut b, 1 << 20);
    b.build()
}

fn pha_client(chain: &Chain, sock: &TcpStream) -> Ssl {
    pha_client_with(chain, sock, &|_| {})
}

fn pha_client_with(chain: &Chain, sock: &TcpStream, f: &dyn Fn(&mut SslContextBuilder)) -> Ssl {
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    chain.install(&mut b);
    tls13(&mut b);
    f(&mut b);
    let ssl = socket_ssl(&b.build(), sock);
    unsafe { SSL_set_post_handshake_auth(ssl.as_ptr(), 1) };
    ssl
}

fn do_handshake(ssl: &SslRef, what: &str) {
    let r = unsafe { ffi::SSL_do_handshake(ssl.as_ptr()) };
    assert_eq!(
        r,
        1,
        "{what} handshake: {}",
        openssl::error::ErrorStack::get()
    );
}

/// Upper bound of the client's PHA flight (Certificate, CertificateVerify,
/// Finished) on the wire, from local facts only plus the protocol maxima of
/// what the peer chooses: certificate_request_context ≤ 255 bytes, hash ≤ 48
/// (SHA-384), each message in its own records of ≤ 2^14 plaintext, record
/// overhead 5 + 1 (inner type) + 16 (AEAD tag), no padding.
fn pha_bound(ders: &[usize], sig_max: usize) -> usize {
    let wire = |m: usize| m + m.div_ceil(16384) * (5 + 1 + 16);
    let cert = 4 + 1 + 255 + 3 + ders.iter().map(|d| 3 + d + 2).sum::<usize>();
    let cv = 4 + 2 + 2 + sig_max;
    let fin = 4 + 48;
    wire(cert) + wire(cv) + wire(fin)
}

/// The same with the values this run had (context 32 B as OpenSSL's server
/// sends, SHA-256 suite), for checking the model against the wire.
fn pha_exact_msgs(ders: &[usize]) -> usize {
    4 + 1 + 32 + 3 + ders.iter().map(|d| 3 + d + 2).sum::<usize>()
}

struct PhaRun {
    client: Tap,
    server: Tap,
}

/// Handshake, then `rounds` times: the server sends CertificateRequest + "x"
/// and reads "y"; the client reads "x" (inside SSL_read, tapped) and writes "y".
fn pha_rounds(chain: &Chain, rounds: usize) -> PhaRun {
    pha_rounds_with(chain, rounds, &|_| {})
}

fn pha_rounds_with(chain: &Chain, rounds: usize, f: &dyn Fn(&mut SslContextBuilder)) -> PhaRun {
    let (ss, cs) = tcp_pair();
    let server = socket_ssl(&pha_server_ctx(), &ss);
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        tap(&server, 0);
        do_handshake(&server, "server");
        arm();
        tap_in_read(true); // everything the server reads, it reads in SSL_read
        for i in 0..rounds {
            assert_eq!(
                unsafe { SSL_verify_client_post_handshake(server.as_ptr()) },
                1,
                "round {i}: {}",
                openssl::error::ErrorStack::get()
            );
            do_handshake(&server, "server PHA request");
            assert_eq!(write_ex(&server, b"x"), (1, 1));
            assert_eq!(read_exact(&server, 1), b"y", "round {i}");
            assert!(
                server.peer_certificate().is_some(),
                "round {i}: no client certificate"
            );
        }
        let tp = tap_take();
        drop(ss);
        tp
    });
    let mut client = pha_client_with(chain, &cs, f);
    client.set_connect_state();
    tap(&client, 1);
    do_handshake(&client, "client");
    arm();
    for _ in 0..rounds {
        tap_in_read(true);
        assert_eq!(read_exact(&client, 1), b"x");
        tap_in_read(false);
        assert_eq!(write_ex(&client, b"y"), (1, 1));
    }
    let client_tap = tap_take();
    let server_tap = t.join().unwrap();
    PhaRun {
        client: client_tap,
        server: server_tap,
    }
}

const CHAINS: [(&str, &str); 7] = [
    ("EC", "EC"),
    ("ML-DSA-44", "ML-DSA-44"),
    ("ML-DSA-65", "ML-DSA-65"),
    ("ML-DSA-87", "ML-DSA-87"),
    ("ML-DSA-65", "SLH-DSA-SHA2-128s"),
    ("ML-DSA-87", "SLH-DSA-SHA2-256s"),
    ("ML-DSA-87", "SLH-DSA-SHA2-256f"),
];

/// A17: a TLS 1.3 client's answer to a post-handshake CertificateRequest
/// (Certificate, CertificateVerify, Finished) is written inside the SSL_read
/// that reads the request, not deferred to a later write; its size is the
/// local chain plus fixed framing, bounded by `pha_bound` (local facts and
/// protocol maxima only: the peer cannot make it larger).
#[test]
fn a17_pha_flight_written_in_read() {
    println!(
        "{:<30} {:>16} {:>8} {:>8} {:>8} {:>8} {:>8}",
        "chain", "DER leaf+ca", "sig max", "flight", "bound", "records", "> 16KiB"
    );
    for (l, c) in CHAINS {
        let chain = Chain::new(l, c);
        let ders = chain.der_lens();
        let sig_max = chain.key.size();
        // Verify the exact uncompressed sizing model regardless of which
        // compression algorithms the local OpenSSL build enables by default.
        // SSL_OP_NO_TX_CERTIFICATE_COMPRESSION (OpenSSL >= 3.2), bit 32.
        let uncompressed = pha_rounds_with(&chain, 1, &|b| {
            b.set_options(SslOptions::from_bits_retain(1 << 32));
        });
        let default = pha_rounds(&chain, 1);
        for (r, force_plain) in [(&uncompressed, true), (&default, false)] {
            let t = &r.client;
            let kinds: Vec<u8> = t.msgs.iter().map(|m| m.0).collect();
            let cert = kinds.first().copied().unwrap_or(0);
            assert!(
                cert == MT_CERTIFICATE || (!force_plain && cert == MT_COMPRESSED_CERTIFICATE),
                "{}: {:?}",
                chain.name(),
                t.msgs
            );
            assert_eq!(
                kinds,
                [cert, MT_CERTIFICATE_VERIFY, MT_FINISHED],
                "{}: {:?}",
                chain.name(),
                t.msgs
            );
            assert!(
                t.msgs.iter().all(|m| m.2),
                "{}: a PHA message was written outside SSL_read: {:?}",
                chain.name(),
                t.msgs
            );
            assert_eq!(t.wire_outside, 23, "{}", chain.name());
            let plain_len = pha_exact_msgs(&ders);
            if cert == MT_CERTIFICATE {
                assert_eq!(
                    t.msgs[0].1,
                    plain_len,
                    "{}: Certificate message",
                    chain.name()
                );
            } else {
                println!(
                    "{}: compressed Certificate {} B (plain {plain_len} B)",
                    chain.name(),
                    t.msgs[0].1
                );
            }
            assert!(
                t.msgs[1].1 <= 8 + sig_max,
                "{}: CertificateVerify {} > 8 + {sig_max}",
                chain.name(),
                t.msgs[1].1
            );
            assert_eq!(
                r.server.wire_in_read,
                t.wire_in_read + t.wire_outside,
                "{}",
                chain.name()
            );
            // Compression can expand the certificate. The precise local
            // bound applies to uncompressed flights; W2c bounds both.
            let bound = if cert == MT_CERTIFICATE {
                pha_bound(&ders, sig_max)
            } else {
                16_865_496
            };
            assert!(
                t.wire_in_read <= bound,
                "{}: flight {} > bound {bound}",
                chain.name(),
                t.wire_in_read
            );
            println!(
                "{:<30} {:>7}+{:<8} {:>8} {:>8} {:>8} {:>8} {:>8} (cert type {cert})",
                chain.name(),
                ders[0],
                ders[1],
                sig_max,
                t.wire_in_read,
                bound,
                t.records_in_read,
                t.wire_in_read > 16384
            );
        }
    }
}

/// A18: the client answers every CertificateRequest it gets, each with a full
/// flight (no limit on how many): after its Finished, OpenSSL's client goes
/// back from SSL_PHA_REQUESTED to SSL_PHA_EXT_SENT (statem_lib.c, 3.6.3), the
/// state in which the next request is accepted (statem_clnt.c). Shown here
/// with requests in sequence (an OpenSSL server cannot send the next one
/// before it has read the answer); a server that sends several without
/// reading gets one flight per request, all written inside the client's read.
#[test]
fn a18_pha_repeated_requests() {
    let chain = Chain::new("ML-DSA-65", "ML-DSA-65");
    let r = pha_rounds(&chain, 3);
    let t = &r.client;
    assert_eq!(t.msgs.len(), 9, "{:?}", t.msgs);
    let (flights, rest) = t.msgs.as_chunks::<3>();
    assert!(rest.is_empty());
    for flight in flights {
        assert!(
            matches!(flight[0].0, MT_CERTIFICATE | MT_COMPRESSED_CERTIFICATE),
            "{flight:?}"
        );
        assert_eq!(
            (flight[1].0, flight[2].0),
            (MT_CERTIFICATE_VERIFY, MT_FINISHED),
            "{flight:?}"
        );
    }
    assert!(t.msgs.iter().all(|m| m.2), "{:?}", t.msgs);
    println!(
        "3 requests -> 3 flights, {} B in reads, {} records",
        t.wire_in_read, t.records_in_read
    );
}

/// The outcome of a TCP handshake where the server presents `chain` and the
/// client has `max_cert_list` (None = OpenSSL's default).
fn handshake_with_chain(chain: &Chain, max_cert_list: Option<usize>) -> Result<usize, String> {
    let (ss, cs) = tcp_pair();
    let mut sb = SslContext::builder(SslMethod::tls_server()).unwrap();
    chain.install(&mut sb);
    tls13(&mut sb);
    let server = socket_ssl(&sb.build(), &ss);
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        let r = unsafe { ffi::SSL_do_handshake(server.as_ptr()) };
        let _ = openssl::error::ErrorStack::get(); // the client's alert is expected on failure
        drop(ss);
        r
    });
    let mut cb = SslContext::builder(SslMethod::tls_client()).unwrap();
    cb.set_verify(SslVerifyMode::NONE);
    tls13(&mut cb);
    if let Some(n) = max_cert_list {
        set_max_cert_list(&mut cb, n);
    }
    let mut client = socket_ssl(&cb.build(), &cs);
    tap(&client, 0);
    arm();
    client.set_connect_state();
    let r = unsafe { ffi::SSL_do_handshake(client.as_ptr()) };
    let res = if r == 1 {
        let t = tap_take();
        Ok(t.msgs
            .iter()
            .find(|m| m.0 == MT_CERTIFICATE)
            .map(|m| m.1)
            .unwrap_or(0))
    } else {
        Err(openssl::error::ErrorStack::get().to_string())
    };
    drop(client);
    drop(cs);
    let _ = t.join().unwrap();
    res
}

/// A19: the peer's Certificate message (the one large message a peer chooses
/// the size of) is bounded by `max_cert_list`, OpenSSL's default 102,400 B,
/// set by the caller; larger → handshake fails with "excessive message size".
/// The ML-DSA chains fit the default; an SLH-DSA-SHA2-256f CA does not.
#[test]
fn a19_max_cert_list_bounds_peer_chain() {
    for (l, c) in CHAINS {
        let chain = Chain::new(l, c);
        let ders = chain.der_lens();
        let msg = 4 + 1 + 3 + ders.iter().map(|d| 3 + d + 2).sum::<usize>();
        let default = handshake_with_chain(&chain, None);
        let raised = handshake_with_chain(&chain, Some(1 << 20));
        println!(
            "{:<30} Certificate {msg:>7} B: default {:?} / 1 MiB {:?}",
            chain.name(),
            default.as_ref().map(|_| "ok"),
            raised.as_ref().map(|_| "ok")
        );
        assert_eq!(raised, Ok(msg), "{}", chain.name());
        if msg - 4 <= 102_400 {
            // the limit is on the body (statem_lib tls_get_message_body)
            assert_eq!(default, Ok(msg), "{}", chain.name());
        } else {
            let e = default.expect_err(&chain.name());
            assert!(
                e.contains("excessive message size"),
                "{}: {e}",
                chain.name()
            );
        }
    }
}

// ---- A20: what a write BIO can tell about the bytes it is given ----

type BioWrite = unsafe extern "C" fn(*mut ffi::BIO, *const libc::c_char, c_int) -> c_int;
type BioCtrl =
    unsafe extern "C" fn(*mut ffi::BIO, c_int, libc::c_long, *mut c_void) -> libc::c_long;

extern "C" {
    fn BIO_meth_new(t: c_int, name: *const libc::c_char) -> *mut ffi::BIO_METHOD;
    fn BIO_meth_set_write(m: *mut ffi::BIO_METHOD, f: BioWrite) -> c_int;
    fn BIO_meth_set_ctrl(m: *mut ffi::BIO_METHOD, f: BioCtrl) -> c_int;
    fn BIO_new(m: *const ffi::BIO_METHOD) -> *mut ffi::BIO;
    fn BIO_set_init(b: *mut ffi::BIO, init: c_int);
    fn SSL_set0_wbio(s: *mut ffi::SSL, b: *mut ffi::BIO);
    fn SSL_get_state(s: *const ffi::SSL) -> c_int;
}

const TLS_ST_OK: c_int = 1;
const TLS_ST_CW_CERT: c_int = 14;
const TLS_ST_CW_COMP_CERT: c_int = 15;
const TLS_ST_CW_CERT_VRFY: c_int = 17;
const TLS_ST_CW_FINISHED: c_int = 20;
const TLS_ST_CW_KEY_UPDATE: c_int = 47;

/// The SSL and fd the probe BIO of this thread belongs to, and what it saw:
/// (bytes, SSL_get_state at the time of the write).
struct Probe {
    ssl: *const ffi::SSL,
    fd: c_int,
    writes: Vec<(usize, c_int)>,
}

thread_local! {
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

unsafe extern "C" fn probe_write(
    _b: *mut ffi::BIO,
    data: *const libc::c_char,
    len: c_int,
) -> c_int {
    PROBE.with(|p| {
        let mut p = p.borrow_mut();
        let p = p.as_mut().unwrap();
        let st = SSL_get_state(p.ssl);
        p.writes.push((len as usize, st));
        // blocking socket: write all
        let mut off = 0usize;
        while off < len as usize {
            let r = libc::write(p.fd, data.add(off).cast(), len as usize - off);
            assert!(r > 0, "probe write: {}", errno());
            off += r as usize;
        }
        len
    })
}

unsafe extern "C" fn probe_ctrl(
    _b: *mut ffi::BIO,
    cmd: c_int,
    _n: libc::c_long,
    _p: *mut c_void,
) -> libc::c_long {
    (cmd == 11) as libc::c_long // BIO_CTRL_FLUSH: ok; everything else unsupported
}

/// Replace `ssl`'s write BIO by the probe (after the handshake, as nbtls's W1).
fn install_probe(ssl: &SslRef, fd: c_int) {
    unsafe {
        let m = BIO_meth_new(
            0x400 | 0x80, /* BIO_TYPE_SOURCE_SINK | own index */
            c"nbtls-probe".as_ptr(),
        );
        assert_eq!(BIO_meth_set_write(m, probe_write), 1);
        assert_eq!(BIO_meth_set_ctrl(m, probe_ctrl), 1);
        let b = BIO_new(m);
        BIO_set_init(b, 1);
        PROBE.with(|p| {
            *p.borrow_mut() = Some(Probe {
                ssl: ssl.as_ptr(),
                fd,
                writes: vec![],
            })
        });
        SSL_set0_wbio(ssl.as_ptr(), b);
    }
}

fn probe_take() -> Vec<(usize, c_int)> {
    PROBE.with(|p| std::mem::take(&mut p.borrow_mut().as_mut().unwrap().writes))
}

/// A20: inside the write BIO, `SSL_get_state` names the message whose records
/// are being written: a post-handshake-auth flight arrives as writes in
/// TLS_ST_CW_CERT (or CW_COMP_CERT), CW_CERT_VRFY, CW_FINISHED, in that order;
/// a KeyUpdate answer in CW_KEY_UPDATE; application data in TLS_ST_OK. So a
/// write BIO can tell the bytes of one flight apart without a callback slot
/// (msg / info callbacks belong to the caller) and without predicting the
/// chain OpenSSL builds (auto chain from the store, compression).
#[test]
fn a20_write_bio_sees_message_state() {
    use std::os::fd::AsRawFd;
    let chain = Chain::new("ML-DSA-87", "ML-DSA-87");
    let (ss, cs) = tcp_pair();
    let server = socket_ssl(&pha_server_ctx(), &ss);
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        do_handshake(&server, "server");
        for _ in 0..2 {
            assert_eq!(
                unsafe { SSL_verify_client_post_handshake(server.as_ptr()) },
                1
            );
            do_handshake(&server, "server PHA request");
            assert_eq!(write_ex(&server, b"x"), (1, 1));
            assert_eq!(read_exact(&server, 1), b"y");
        }
        // KeyUpdate (requested): the client answers
        assert_eq!(
            unsafe { SSL_key_update(server.as_ptr(), SSL_KEY_UPDATE_REQUESTED) },
            1
        );
        assert_eq!(write_ex(&server, b"k"), (1, 1));
        assert_eq!(read_exact(&server, 1), b"z");
        drop(ss);
    });
    let mut client = pha_client(&chain, &cs);
    client.set_connect_state();
    do_handshake(&client, "client");
    install_probe(&client, cs.as_raw_fd());
    let mut rounds = vec![];
    for _ in 0..2 {
        assert_eq!(read_exact(&client, 1), b"x");
        let in_read = probe_take();
        assert_eq!(write_ex(&client, b"y"), (1, 1));
        rounds.push((in_read, probe_take()));
    }
    assert_eq!(read_exact(&client, 1), b"k");
    let ku_read = probe_take();
    assert_eq!(write_ex(&client, b"z"), (1, 1));
    let ku_write = probe_take();
    t.join().unwrap();

    for (i, (in_read, app)) in rounds.iter().enumerate() {
        println!("PHA round {i}: writes in SSL_read {in_read:?}, then app write {app:?}");
        let states: Vec<c_int> = in_read.iter().map(|w| w.1).collect();
        let mut dedup = states.clone();
        dedup.dedup();
        let cert = if dedup[0] == TLS_ST_CW_COMP_CERT {
            TLS_ST_CW_COMP_CERT
        } else {
            TLS_ST_CW_CERT
        };
        assert_eq!(
            dedup,
            [cert, TLS_ST_CW_CERT_VRFY, TLS_ST_CW_FINISHED],
            "round {i}"
        );
        assert!(app.iter().all(|w| w.1 == TLS_ST_OK), "round {i}: {app:?}");
    }
    // the KeyUpdate answer: OpenSSL defers it to the next write (A15), there in CW_KEY_UPDATE
    println!("KeyUpdate: writes in SSL_read {ku_read:?}, in the next SSL_write {ku_write:?}");
    let all: Vec<(usize, c_int)> = ku_read.iter().chain(ku_write.iter()).copied().collect();
    assert_eq!(
        all.iter().filter(|w| w.1 == TLS_ST_CW_KEY_UPDATE).count(),
        1,
        "{all:?}"
    );
    assert!(
        all.iter()
            .all(|w| w.1 == TLS_ST_CW_KEY_UPDATE || w.1 == TLS_ST_OK),
        "{all:?}"
    );
}

// ---- A21: how finely OpenSSL can cut a handshake message into records ----

const SSL_CTRL_SET_MAX_SEND_FRAGMENT: c_int = 52;
const SSL_CTRL_SET_SPLIT_SEND_FRAGMENT: c_int = 125;
const SSL_CTRL_SET_MAX_PIPELINES: c_int = 126;

extern "C" {
    fn SSL_CTX_set_block_padding(ctx: *mut ffi::SSL_CTX, block: usize) -> c_int;
}

fn ctrl(b: &mut SslContextBuilder, cmd: c_int, v: libc::c_long) {
    let r = unsafe { ffi::SSL_CTX_ctrl(b.as_ptr(), cmd, v, std::ptr::null_mut()) };
    assert_eq!(
        r,
        1,
        "SSL_CTX_ctrl {cmd} {v}: {}",
        openssl::error::ErrorStack::get()
    );
}

/// A21: how finely OpenSSL cuts a handshake message into records is the
/// caller's configuration, not the protocol's: records carry
/// min(max_send_fragment, split_send_fragment) bytes of the message (the last
/// one less). `max_send_fragment` refuses < 512, but `split_send_fragment`
/// takes anything ≥ 1 and applies to handshake messages too, with or without
/// pipelines: split 1 → one record per message byte (23 B on the wire per
/// byte). Padding fills records up to the fragment limit and never adds one.
/// So a flight's wire size is Σ m_i + records · 22 (+ padding), with the
/// record count set locally; the peer has no say in it (A17).
#[test]
fn a21_record_cutting_is_local_config() {
    let chain = Chain::new("ML-DSA-87", "ML-DSA-87");
    // split 1 makes one record (one mbuf) per byte: an EC answer (~800 B), not
    // the ML-DSA-87 one (19,519 B → 447,419 B, measured once alone): tiny
    // records are budgeted by count on the FreeBSD test host (it went down 2026-12-22)
    let small = Chain::new("EC", "EC");
    // (name, effective fragment, padded, setup)
    type Setup<'a> = &'a dyn Fn(&mut SslContextBuilder);
    let variants: [(&str, usize, bool, Setup<'_>); 5] = [
        ("default", 16384, false, &|_| {}),
        ("max_send_fragment 512", 512, false, &|b| {
            ctrl(b, SSL_CTRL_SET_MAX_SEND_FRAGMENT, 512)
        }),
        ("max_send 512 + split 1 + pipelines 32", 1, false, &|b| {
            ctrl(b, SSL_CTRL_SET_MAX_SEND_FRAGMENT, 512);
            ctrl(b, SSL_CTRL_SET_SPLIT_SEND_FRAGMENT, 1);
            ctrl(b, SSL_CTRL_SET_MAX_PIPELINES, 32);
        }),
        ("split 100 (no pipelines)", 100, false, &|b| {
            ctrl(b, SSL_CTRL_SET_SPLIT_SEND_FRAGMENT, 100)
        }),
        ("max_send 512 + block padding 16384", 512, true, &|b| {
            ctrl(b, SSL_CTRL_SET_MAX_SEND_FRAGMENT, 512);
            assert_eq!(unsafe { SSL_CTX_set_block_padding(b.as_ptr(), 16384) }, 1);
        }),
    ];
    for (name, frag, padded, f) in variants {
        let r = pha_rounds_with(if frag == 1 { &small } else { &chain }, 1, f);
        let t = &r.client;
        let msgs: Vec<usize> = t.msgs.iter().map(|m| m.1).collect();
        let total: usize = msgs.iter().sum();
        let want_records: usize = msgs.iter().map(|m| m.div_ceil(frag)).sum();
        println!(
            "{name:<40} msgs {msgs:?}: {} records (Σ ceil(m/{frag}) = {want_records}), {} B on the wire (Σ m + 22·records = {})",
            t.records_in_read,
            t.wire_in_read,
            total + 22 * t.records_in_read
        );
        assert_eq!(t.records_in_read, want_records, "{name}");
        if padded {
            assert!(t.wire_in_read >= total + 22 * t.records_in_read, "{name}");
            assert!(
                t.wire_in_read <= t.records_in_read * (5 + frag + 16 + 1),
                "{name}"
            );
        } else {
            assert_eq!(t.wire_in_read, total + 22 * t.records_in_read, "{name}");
        }
    }
}

// ---- A22: how OpenSSL reports the negotiated group ----

extern "C" {
    fn SSL_get0_group_name(s: *mut ffi::SSL) -> *const libc::c_char;
}
const SSL_CTRL_GET_NEGOTIATED_GROUP: c_int = 134;
const TLSEXT_NID_UNKNOWN: libc::c_long = 0x100_0000;

/// (SSL_get_negotiated_group, SSL_get0_group_name) on both ends of a TLS 1.3
/// handshake restricted to `group`.
fn negotiated(group: &str) -> Option<[(libc::c_long, String); 2]> {
    let (ss, cs) = tcp_pair();
    let mk = |server: bool| {
        let mut b = SslContext::builder(if server {
            SslMethod::tls_server()
        } else {
            SslMethod::tls_client()
        })
        .unwrap();
        if server {
            Chain::new("EC", "EC").install(&mut b);
        } else {
            b.set_verify(SslVerifyMode::NONE);
        }
        tls13(&mut b);
        b.set_groups_list(group).ok()?;
        Some(b.build())
    };
    let (sc, cc) = (mk(true)?, mk(false)?);
    let q = |s: &SslRef| unsafe {
        let v = ffi::SSL_ctrl(
            s.as_ptr(),
            SSL_CTRL_GET_NEGOTIATED_GROUP,
            0,
            std::ptr::null_mut(),
        );
        let n = SSL_get0_group_name(s.as_ptr());
        (
            v,
            if n.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(n).to_string_lossy().into_owned()
            },
        )
    };
    let server = socket_ssl(&sc, &ss);
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        let ok = unsafe { ffi::SSL_do_handshake(server.as_ptr()) } == 1;
        let r = q(&server);
        drop(ss);
        ok.then_some(r)
    });
    let mut client = socket_ssl(&cc, &cs);
    client.set_connect_state();
    let ok = unsafe { ffi::SSL_do_handshake(client.as_ptr()) } == 1;
    let c = q(&client);
    let s = t.join().unwrap();
    let _ = openssl::error::ErrorStack::get();
    (ok && s.is_some()).then(|| [s.unwrap(), c])
}

/// A22: SSL_get_negotiated_group reports a NID for groups OpenSSL has one
/// for, else TLSEXT_nid_unknown | the IANA codepoint; both ends agree.
/// SSL_get0_group_name's spelling is OpenSSL's (case differs from IANA's for
/// some). Observation of every TLS 1.3 group of this build; the table nbtls
/// maps from is checked against the IANA codepoints by the oracle.
#[test]
fn a22_negotiated_group_reporting() {
    let all = [
        "X25519",
        "X448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
        "brainpoolP256r1tls13",
        "brainpoolP384r1tls13",
        "brainpoolP512r1tls13",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "SecP256r1MLKEM768",
        "X25519MLKEM768",
        "SecP384r1MLKEM1024",
        "X448MLKEM1024",
        "curveSM2MLKEM768",
    ];
    for g in all {
        match negotiated(g) {
            None => println!("{g:<22} not available in this build"),
            Some([(sv, sn), (cv, cn)]) => {
                assert_eq!((sv, &sn), (cv, &cn), "{g}: both ends agree");
                let shown = if sv & TLSEXT_NID_UNKNOWN != 0 {
                    format!("unknown | {:#06x}", sv & 0xffff)
                } else {
                    format!("NID {sv}")
                };
                println!("{g:<22} {shown:<18} name {sn:?}");
            }
        }
    }
}
