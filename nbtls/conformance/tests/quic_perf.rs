// SPDX-License-Identifier: BSD-2-Clause
//! Performance and load of the QUIC part, through nbtls_quic.h only (like
//! quic_boundary). Not verification: numbers to compare before/after a change,
//! plus load checks that must hold (no growth under churn, many live sessions).
//! All #[ignore]; run one at a time, single-threaded:
//!   NBTLS_ZIG_ARGS=-Dquic cargo test --release --test quic_perf -- --ignored --nocapture --test-threads 1
#![cfg(nbtls_quic)]
#![allow(non_camel_case_types)]

mod common;

extern crate nbtls_conformance;

use std::collections::VecDeque;
use std::ffi::{c_int, c_void};
use std::hint::black_box;
use std::time::{Duration, Instant};

use foreign_types::ForeignType;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVerifyMode, SslVersion};

#[repr(C)]
struct nbtls_quic {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct KeyInfo {
    suite: u16,
    level: u32,
    direction: u32,
    generation: u32,
    tag_len: u32,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

#[repr(C)]
#[derive(Debug, Default)]
struct InitialInfo {
    packet_len: usize,
    payload_off: usize,
    payload_len: usize,
    pn: u64,
    pn_len: usize,
}

const OK: c_int = 0;
const WANT_DATA: c_int = 1;
const ERROR: c_int = 2;
const MISUSE: c_int = 3;
const SERVER: c_int = 0;
const CLIENT: c_int = 1;
const APPLICATION: u32 = 3;
const READ: u32 = 0;
const WRITE: u32 = 1;

extern "C" {
    fn nbtls_quic_new(ssl: *mut c_void, role: c_int, flags: u32) -> *mut nbtls_quic;
    fn nbtls_quic_free(q: *mut nbtls_quic);
    fn nbtls_quic_set_transport_params(q: *mut nbtls_quic, p: *const u8, len: usize) -> c_int;
    fn nbtls_quic_set_initial(
        q: *mut nbtls_quic,
        version: u32,
        dcid: *const u8,
        len: usize,
        tx: *mut u64,
        rx: *mut u64,
    ) -> c_int;
    fn nbtls_quic_provide(q: *mut nbtls_quic, level: u32, buf: *const u8, len: usize) -> c_int;
    fn nbtls_quic_handshake(q: *mut nbtls_quic) -> c_int;
    fn nbtls_quic_take_key(q: *mut nbtls_quic, id: *mut u64) -> c_int;
    fn nbtls_quic_take_crypto(
        q: *mut nbtls_quic,
        level: *mut u32,
        buf: *mut u8,
        len: usize,
        out_n: *mut usize,
    ) -> c_int;
    fn nbtls_quic_seal(
        q: *mut nbtls_quic,
        id: u64,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        payload: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> c_int;
    fn nbtls_quic_open(
        q: *mut nbtls_quic,
        id: u64,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        buf: *mut u8,
        len: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn nbtls_quic_hp_mask(q: *mut nbtls_quic, id: u64, sample: *const u8, mask: *mut u8) -> c_int;
    fn nbtls_quic_get_key_info(q: *mut nbtls_quic, id: u64, info: *mut KeyInfo) -> c_int;
    fn nbtls_quic_retire(q: *mut nbtls_quic, id: u64) -> c_int;
    fn nbtls_quic_key_update(q: *mut nbtls_quic, id: u64, next: *mut u64) -> c_int;
    fn nbtls_quic_initial_open(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pkt: *mut u8,
        len: usize,
        out: *mut InitialInfo,
    ) -> c_int;
    fn nbtls_quic_initial_seal(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        payload: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> c_int;
    fn nbtls_quic_initial_open_payload(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        buf: *mut u8,
        len: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn nbtls_quic_initial_hp_mask(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        sample: *const u8,
        mask: *mut u8,
    ) -> c_int;
}

// ---- harness (in-memory handshake, as in quic_boundary) ---------------------------

fn ctx(server: bool, suites: &str, groups: &str) -> SslContext {
    let mut b = if server {
        let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
        let (key, cert) = common::cert();
        b.set_private_key(&key).unwrap();
        b.set_certificate(&cert).unwrap();
        b
    } else {
        let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
        b.set_verify(SslVerifyMode::NONE);
        b
    };
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_ciphersuites(suites).unwrap();
    b.set_groups_list(groups).unwrap();
    b.build()
}

struct Side {
    q: *mut nbtls_quic,
    _ssl: Ssl,
    keys: Vec<(u64, KeyInfo)>,
}

impl Drop for Side {
    fn drop(&mut self) {
        unsafe { nbtls_quic_free(self.q) };
    }
}

const DCID: &[u8] = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";

impl Side {
    fn new(server: bool, c: &SslContext) -> Side {
        let ssl = Ssl::new(c).unwrap();
        let q =
            unsafe { nbtls_quic_new(ssl.as_ptr().cast(), if server { SERVER } else { CLIENT }, 0) };
        assert!(!q.is_null());
        let tp = b"transport-params";
        assert_eq!(
            unsafe { nbtls_quic_set_transport_params(q, tp.as_ptr(), tp.len()) },
            OK
        );
        let (mut tx, mut rx) = (0, 0);
        assert_eq!(
            unsafe { nbtls_quic_set_initial(q, 1, DCID.as_ptr(), DCID.len(), &mut tx, &mut rx) },
            OK
        );
        let mut keys = vec![];
        for id in [tx, rx] {
            let mut i = KeyInfo::default();
            assert_eq!(unsafe { nbtls_quic_get_key_info(q, id, &mut i) }, OK);
            keys.push((id, i));
        }
        Side { q, _ssl: ssl, keys }
    }

    fn collect(&mut self, out: &mut VecDeque<(u32, Vec<u8>)>) {
        loop {
            let mut id = 0;
            assert_eq!(unsafe { nbtls_quic_take_key(self.q, &mut id) }, OK);
            if id == 0 {
                break;
            }
            let mut i = KeyInfo::default();
            assert_eq!(unsafe { nbtls_quic_get_key_info(self.q, id, &mut i) }, OK);
            self.keys.push((id, i));
        }
        let mut buf = [0u8; 4096];
        loop {
            let (mut level, mut n) = (0, 0);
            assert_eq!(
                unsafe {
                    nbtls_quic_take_crypto(self.q, &mut level, buf.as_mut_ptr(), buf.len(), &mut n)
                },
                OK
            );
            if n == 0 {
                break;
            }
            out.push_back((level, buf[..n].to_vec()));
        }
    }

    fn step(
        &mut self,
        inq: &mut VecDeque<(u32, Vec<u8>)>,
        outq: &mut VecDeque<(u32, Vec<u8>)>,
    ) -> c_int {
        loop {
            let mut fed = 0;
            while let Some((l, b)) = inq.front() {
                match unsafe { nbtls_quic_provide(self.q, *l, b.as_ptr(), b.len()) } {
                    OK => {
                        inq.pop_front();
                        fed += 1;
                    }
                    MISUSE => break,
                    e => panic!("provide: {e}"),
                }
            }
            let r = unsafe { nbtls_quic_handshake(self.q) };
            self.collect(outq);
            if r == ERROR || fed == 0 {
                return r;
            }
        }
    }

    fn key(&self, level: u32, dir: u32) -> u64 {
        self.keys
            .iter()
            .rev()
            .find(|(_, i)| i.level == level && i.direction == dir)
            .unwrap()
            .0
    }
}

/// One full handshake in memory; returns (client, server), both established.
fn handshake(cc: &SslContext, sc: &SslContext) -> (Side, Side) {
    let (mut c, mut s) = (Side::new(false, cc), Side::new(true, sc));
    let (mut to_s, mut to_c) = (VecDeque::new(), VecDeque::new());
    for _ in 0..32 {
        let rc = c.step(&mut to_c, &mut to_s);
        let rs = s.step(&mut to_s, &mut to_c);
        assert!(rc != ERROR && rs != ERROR, "handshake failed");
        if rc == OK && rs == OK && to_s.is_empty() {
            // drain tickets so the client's post-handshake state is final
            c.step(&mut to_c, &mut to_s);
            return (c, s);
        }
        assert!(rc == OK || rc == WANT_DATA);
    }
    panic!("handshake did not finish");
}

fn report(what: &str, n: u64, bytes_each: usize, t: Duration) {
    let ns = t.as_nanos() as f64 / n as f64;
    if bytes_each > 0 {
        let gbps = (bytes_each as f64 * 8.0 * n as f64) / t.as_secs_f64() / 1e9;
        println!("{what:<48} {ns:>9.0} ns/op  {gbps:>6.2} Gbit/s");
    } else {
        println!("{what:<48} {ns:>9.0} ns/op  {:>9.0} op/s", 1e9 / ns);
    }
}

const SUITES: [(&str, &str); 3] = [
    ("TLS_AES_128_GCM_SHA256", "aes128"),
    ("TLS_AES_256_GCM_SHA384", "aes256"),
    ("TLS_CHACHA20_POLY1305_SHA256", "chacha"),
];

// ---- packet protection ---------------------------------------------------------------

/// 1-RTT: what a sender does per packet (seal + HP mask) and what a receiver
/// does (HP mask + open), for full-size and ACK-size packets.
#[test]
#[ignore]
fn perf_1rtt_protect() {
    for (suite, name) in SUITES {
        let (c, s) = handshake(&ctx(false, suite, "X25519"), &ctx(true, suite, "X25519"));
        let (w, r) = (c.key(APPLICATION, WRITE), s.key(APPLICATION, READ));
        for size in [1200usize, 40] {
            let hdr = [0x40u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            let n: u64 = if size > 100 { 200_000 } else { 500_000 };
            let mut buf = vec![0x42u8; size + 16];
            let mut mask = [0u8; 5];
            let t = Instant::now();
            for pn in 0..n {
                let (p, tag) = buf.split_at_mut(size);
                assert_eq!(
                    unsafe {
                        nbtls_quic_seal(
                            c.q,
                            w,
                            pn,
                            hdr.as_ptr(),
                            hdr.len(),
                            p.as_mut_ptr(),
                            size,
                            tag.as_mut_ptr(),
                        )
                    },
                    OK
                );
                assert_eq!(
                    unsafe { nbtls_quic_hp_mask(c.q, w, buf.as_ptr(), mask.as_mut_ptr()) },
                    OK
                );
            }
            report(
                &format!("1rtt {name} seal+hp {size}B"),
                n,
                size,
                t.elapsed(),
            );
            black_box(&mask);

            // pre-sealed packets so that open succeeds
            let pkts: Vec<Vec<u8>> = (0..256u64)
                .map(|pn| {
                    let mut b = vec![0x42u8; size + 16];
                    let (p, tag) = b.split_at_mut(size);
                    assert_eq!(
                        unsafe {
                            nbtls_quic_seal(
                                c.q,
                                w,
                                pn,
                                hdr.as_ptr(),
                                hdr.len(),
                                p.as_mut_ptr(),
                                size,
                                tag.as_mut_ptr(),
                            )
                        },
                        OK
                    );
                    b
                })
                .collect();
            let mut work = vec![0u8; size + 16];
            let t = Instant::now();
            for i in 0..n {
                let pn = i % 256;
                work.copy_from_slice(&pkts[pn as usize]);
                let mut out = 0;
                assert_eq!(
                    unsafe { nbtls_quic_hp_mask(s.q, r, work.as_ptr(), mask.as_mut_ptr()) },
                    OK
                );
                assert_eq!(
                    unsafe {
                        nbtls_quic_open(
                            s.q,
                            r,
                            pn,
                            hdr.as_ptr(),
                            hdr.len(),
                            work.as_mut_ptr(),
                            work.len(),
                            &mut out,
                        )
                    },
                    OK
                );
            }
            report(
                &format!("1rtt {name} hp+open {size}B"),
                n,
                size,
                t.elapsed(),
            );
        }
    }
}

/// Initial packets without a qsession (QK6/QK7): the per-packet cost a server
/// pays for every client Initial it looks at (a server listener, quinn glue).
#[test]
#[ignore]
fn perf_initial_standalone() {
    let n = 50_000u64;
    let size = 1162usize; // payload of a 1200-byte Initial
    let hdr: Vec<u8> = {
        let mut h = vec![0xc3, 0, 0, 0, 1, DCID.len() as u8];
        h.extend_from_slice(DCID);
        h.extend_from_slice(&[0, 0, 0x44, 0x9e, 0, 0, 0, 2]);
        h
    };
    let mut buf = vec![0u8; size + 16];
    let mut mask = [0u8; 5];
    let t = Instant::now();
    for pn in 0..n {
        let (p, tag) = buf.split_at_mut(size);
        assert_eq!(
            unsafe {
                nbtls_quic_initial_seal(
                    1,
                    DCID.as_ptr(),
                    DCID.len(),
                    CLIENT,
                    pn,
                    hdr.as_ptr(),
                    hdr.len(),
                    p.as_mut_ptr(),
                    size,
                    tag.as_mut_ptr(),
                )
            },
            OK
        );
        assert_eq!(
            unsafe {
                nbtls_quic_initial_hp_mask(
                    1,
                    DCID.as_ptr(),
                    DCID.len(),
                    CLIENT,
                    buf.as_ptr(),
                    mask.as_mut_ptr(),
                )
            },
            OK
        );
    }
    report("initial seal+hp (standalone) 1200B", n, 0, t.elapsed());

    // a real Initial packet for initial_open: header || protected payload
    let pn = 2u64;
    let mut sealed = vec![0u8; size + 16];
    {
        let (p, tag) = sealed.split_at_mut(size);
        assert_eq!(
            unsafe {
                nbtls_quic_initial_seal(
                    1,
                    DCID.as_ptr(),
                    DCID.len(),
                    CLIENT,
                    pn,
                    hdr.as_ptr(),
                    hdr.len(),
                    p.as_mut_ptr(),
                    size,
                    tag.as_mut_ptr(),
                )
            },
            OK
        );
    }
    let mut pkt = hdr.clone();
    pkt.extend_from_slice(&sealed);
    let pn_off = hdr.len() - 4;
    assert_eq!(
        unsafe {
            nbtls_quic_initial_hp_mask(
                1,
                DCID.as_ptr(),
                DCID.len(),
                CLIENT,
                pkt[pn_off + 4..].as_ptr(),
                mask.as_mut_ptr(),
            )
        },
        OK
    );
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    let mut work = pkt.clone();
    let t = Instant::now();
    for _ in 0..n {
        work.copy_from_slice(&pkt);
        let mut info = InitialInfo::default();
        assert_eq!(
            unsafe {
                nbtls_quic_initial_open(
                    1,
                    std::ptr::null(),
                    0,
                    CLIENT,
                    work.as_mut_ptr(),
                    work.len(),
                    &mut info,
                )
            },
            OK
        );
    }
    report("initial_open (listener) 1200B", n, 0, t.elapsed());

    let src = sealed_with(&hdr, &sealed);
    let t = Instant::now();
    for _ in 0..n {
        work.copy_from_slice(&src);
        let mut out = 0;
        assert_eq!(
            unsafe {
                nbtls_quic_initial_open_payload(
                    1,
                    DCID.as_ptr(),
                    DCID.len(),
                    CLIENT,
                    pn,
                    hdr.as_ptr(),
                    hdr.len(),
                    work[hdr.len()..].as_mut_ptr(),
                    size + 16,
                    &mut out,
                )
            },
            OK
        );
    }
    report("initial open_payload (standalone) 1200B", n, 0, t.elapsed());
}

fn sealed_with(hdr: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut v = hdr.to_vec();
    v.extend_from_slice(sealed);
    v
}

// ---- handshakes ---------------------------------------------------------------------

/// Full handshakes in memory (both sides in this thread): nbtls + OpenSSL cost
/// per connection, by key exchange.
#[test]
#[ignore]
fn perf_handshake() {
    for groups in ["X25519", "X25519MLKEM768"] {
        let (cc, sc) = (
            ctx(false, "TLS_AES_128_GCM_SHA256", groups),
            ctx(true, "TLS_AES_128_GCM_SHA256", groups),
        );
        let n = 1000u64;
        let t = Instant::now();
        for _ in 0..n {
            black_box(handshake(&cc, &sc));
        }
        report(
            &format!("handshake pair (client+server) {groups}"),
            n,
            0,
            t.elapsed(),
        );
    }
}

// ---- load ---------------------------------------------------------------------------

fn rss_kib() -> i64 {
    // current resident size (getrusage's ru_maxrss only ever grows)
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

/// Many live established sessions at once: memory per session (RSS delta)
/// and that every one still protects packets afterwards.
#[test]
#[ignore]
fn load_many_sessions() {
    let n = std::env::var("NBTLS_PERF_SESSIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000usize);
    let (cc, sc) = (
        ctx(false, "TLS_AES_128_GCM_SHA256", "X25519"),
        ctx(true, "TLS_AES_128_GCM_SHA256", "X25519"),
    );
    // warm up allocator and OpenSSL caches
    drop(handshake(&cc, &sc));
    let before = rss_kib();
    let t = Instant::now();
    // NBTLS_PERF_RETIRE=1: retire Initial and Handshake keys after the handshake,
    // as a QUIC stack does once the handshake is confirmed
    let retire = std::env::var("NBTLS_PERF_RETIRE").is_ok_and(|v| v == "1");
    let mut live = Vec::with_capacity(n);
    for _ in 0..n {
        let (mut c, mut s) = handshake(&cc, &sc);
        if retire {
            for side in [&mut c, &mut s] {
                let q = side.q;
                side.keys.retain(|(id, i)| {
                    if i.level == APPLICATION {
                        return true;
                    }
                    assert_eq!(unsafe { nbtls_quic_retire(q, *id) }, OK);
                    false
                });
            }
        }
        live.push((c, s));
    }
    let el = t.elapsed();
    let after = rss_kib();
    println!("{n} session pairs (retire old levels: {retire}) in {el:?}, RSS +{} KiB = {:.1} KiB per pair", after - before, (after - before) as f64 / n as f64);
    let hdr = [0x40u8, 1, 2, 3];
    for (c, s) in &live {
        let (w, r) = (c.key(APPLICATION, WRITE), s.key(APPLICATION, READ));
        let mut b = vec![7u8; 64];
        let (p, tag) = b.split_at_mut(48);
        assert_eq!(
            unsafe {
                nbtls_quic_seal(
                    c.q,
                    w,
                    1,
                    hdr.as_ptr(),
                    4,
                    p.as_mut_ptr(),
                    48,
                    tag.as_mut_ptr(),
                )
            },
            OK
        );
        let mut out = 0;
        assert_eq!(
            unsafe { nbtls_quic_open(s.q, r, 1, hdr.as_ptr(), 4, b.as_mut_ptr(), 64, &mut out) },
            OK
        );
    }
    let t = Instant::now();
    drop(live);
    println!("freed in {:?}", t.elapsed());
}

/// Key churn on one session: many key updates, old generations retired. Time
/// per update and no growth (RSS flat after the first round).
#[test]
#[ignore]
fn load_key_update_churn() {
    let (c, _s) = handshake(
        &ctx(false, "TLS_AES_128_GCM_SHA256", "X25519"),
        &ctx(true, "TLS_AES_128_GCM_SHA256", "X25519"),
    );
    let mut w = c.key(APPLICATION, WRITE);
    let hdr = [0x40u8, 1, 2, 3];
    let mut b = vec![7u8; 1216];
    let round = |w: &mut u64, n: u32| {
        for _ in 0..n {
            let mut next = 0;
            assert_eq!(unsafe { nbtls_quic_key_update(c.q, *w, &mut next) }, OK);
            assert_eq!(unsafe { nbtls_quic_retire(c.q, *w) }, OK);
            *w = next;
        }
    };
    round(&mut w, 10_000);
    let r0 = rss_kib();
    let n = 200_000u32;
    let t = Instant::now();
    round(&mut w, n);
    report("key_update + retire", n as u64, 0, t.elapsed());
    let (p, tag) = b.split_at_mut(1200);
    assert_eq!(
        unsafe {
            nbtls_quic_seal(
                c.q,
                w,
                1,
                hdr.as_ptr(),
                4,
                p.as_mut_ptr(),
                1200,
                tag.as_mut_ptr(),
            )
        },
        OK
    );
    let r1 = rss_kib();
    println!("RSS growth over {n} updates: {} KiB", r1 - r0);
    assert!(r1 - r0 < 1024, "key churn grows memory");
}
