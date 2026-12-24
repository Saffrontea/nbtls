// SPDX-License-Identifier: BSD-2-Clause
//! CONTRACT-quic.md, black box: through nbtls_quic.h only, real libssl, CRYPTO
//! bytes moved in memory. Built only against a -Dquic library
//! (NBTLS_ZIG_ARGS=-Dquic). Declarations are hand-written from nbtls_quic.h.
#![cfg(nbtls_quic)]
#![allow(non_camel_case_types)]

mod common;

// links libnbtls.a (bundled into the helper crate by build.rs)
extern crate nbtls_conformance;

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use foreign_types::ForeignType;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslSessionCacheMode, SslVerifyMode, SslVersion,
};

#[repr(C)]
struct nbtls_quic {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq)]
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
const AUTH_FAILED: c_int = 4;
const BUFFER_EXCEEDED: c_int = 5;
const SHORT_BUFFER: c_int = 6;
const SERVER: c_int = 0;
const CLIENT: c_int = 1;
const INITIAL: u32 = 0;
const HANDSHAKE: u32 = 2;
const APPLICATION: u32 = 3;
const READ: u32 = 0;
const WRITE: u32 = 1;
const FEATURE_QUIC: u32 = 1;

extern "C" {
    fn nbtls_features() -> u32;
    fn nbtls_quic_abi_version() -> u32;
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
    fn nbtls_quic_peer_transport_params(
        q: *mut nbtls_quic,
        buf: *mut u8,
        len: usize,
        out_n: *mut usize,
    ) -> c_int;
    fn nbtls_quic_alert(q: *const nbtls_quic) -> c_int;
    fn nbtls_quic_group(q: *const nbtls_quic) -> u16;
    fn nbtls_quic_last_error(q: *const nbtls_quic, buf: *mut c_char, len: usize) -> usize;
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
    fn SSL_do_handshake(s: *mut openssl_sys::SSL) -> c_int;
    fn SSL_set_fd(s: *mut openssl_sys::SSL, fd: c_int) -> c_int;
}

// ---- configuration -----------------------------------------------------------

#[derive(Clone, Default)]
struct Cfg {
    suites: Option<&'static str>,
    groups: Option<&'static str>,
    verify_peer: bool,
    tickets: Option<Arc<AtomicUsize>>,
}

fn ctx(server: bool, c: &Cfg) -> SslContext {
    let mut b: SslContextBuilder = if server {
        let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
        let (key, cert) = common::cert();
        b.set_private_key(&key).unwrap();
        b.set_certificate(&cert).unwrap();
        b
    } else {
        let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
        b.set_verify(if c.verify_peer {
            SslVerifyMode::PEER
        } else {
            SslVerifyMode::NONE
        });
        b
    };
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    if let Some(s) = c.suites {
        b.set_ciphersuites(s).unwrap();
    }
    if let Some(g) = c.groups {
        b.set_groups_list(g).unwrap();
    }
    if let Some(n) = &c.tickets {
        let n = n.clone();
        b.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        b.set_new_session_callback(move |_, _| {
            n.fetch_add(1, Ordering::SeqCst);
        });
    }
    b.build()
}

// ---- one endpoint ---------------------------------------------------------------

struct Side {
    q: *mut nbtls_quic,
    _ssl: Ssl, // the caller's reference (nbtls holds its own)
    keys: Vec<(u64, KeyInfo)>,
    initial: (u64, u64),
}

impl Drop for Side {
    fn drop(&mut self) {
        unsafe { nbtls_quic_free(self.q) };
    }
}

const DCID: &[u8] = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";

impl Side {
    fn new(server: bool, cfg: &Cfg, tp: &[u8]) -> Side {
        let ssl = Ssl::new(&ctx(server, cfg)).unwrap();
        let q =
            unsafe { nbtls_quic_new(ssl.as_ptr().cast(), if server { SERVER } else { CLIENT }, 0) };
        assert!(!q.is_null(), "nbtls_quic_new");
        assert_eq!(
            unsafe { nbtls_quic_set_transport_params(q, tp.as_ptr(), tp.len()) },
            OK
        );
        let (mut tx, mut rx) = (0, 0);
        assert_eq!(
            unsafe { nbtls_quic_set_initial(q, 1, DCID.as_ptr(), DCID.len(), &mut tx, &mut rx) },
            OK
        );
        let mut s = Side {
            q,
            _ssl: ssl,
            keys: vec![],
            initial: (tx, rx),
        };
        for id in [tx, rx] {
            let i = s.info(id).unwrap();
            s.keys.push((id, i));
        }
        s
    }

    fn info(&self, id: u64) -> Result<KeyInfo, c_int> {
        let mut i = KeyInfo::default();
        match unsafe { nbtls_quic_get_key_info(self.q, id, &mut i) } {
            OK => Ok(i),
            e => Err(e),
        }
    }

    fn err(&self) -> String {
        let mut b = [0 as c_char; 256];
        let n = unsafe { nbtls_quic_last_error(self.q, b.as_mut_ptr(), b.len()) };
        String::from_utf8_lossy(&b[..n].iter().map(|&c| c as u8).collect::<Vec<_>>()).into_owned()
    }

    /// Pull keys, then CRYPTO bytes (QS2), into `out`.
    fn collect(&mut self, out: &mut VecDeque<(u32, Vec<u8>)>) {
        loop {
            let mut id = 0;
            assert_eq!(unsafe { nbtls_quic_take_key(self.q, &mut id) }, OK);
            if id == 0 {
                break;
            }
            let i = self.info(id).unwrap();
            self.keys.push((id, i));
        }
        loop {
            let mut level = 99;
            let mut buf = [0u8; 700]; // odd size: chunks split
            let mut n = 0;
            assert_eq!(
                unsafe {
                    nbtls_quic_take_crypto(self.q, &mut level, buf.as_mut_ptr(), buf.len(), &mut n)
                },
                OK
            );
            if n == 0 {
                break;
            }
            match out.back_mut() {
                Some((l, v)) if *l == level => v.extend_from_slice(&buf[..n]),
                _ => out.push_back((level, buf[..n].to_vec())),
            }
        }
    }

    /// Feed what the current read level accepts, drive, repeat while feeding
    /// made progress (a QUIC stack buffers what it cannot decrypt yet).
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
                    MISUSE => break, // level not readable yet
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
            .map(|k| k.0)
            .unwrap_or_else(|| panic!("no key {level}/{dir}"))
    }
}

struct Run {
    c: Side,
    s: Side,
    rc: c_int,
    rs: c_int,
    to_c: VecDeque<(u32, Vec<u8>)>,
}

fn run(c: Side, s: Side) -> Run {
    let (mut c, mut s) = (c, s);
    let mut to_s = VecDeque::new();
    let mut to_c = VecDeque::new();
    let (mut rc, mut rs) = (WANT_DATA, WANT_DATA);
    for _ in 0..32 {
        rc = c.step(&mut to_c, &mut to_s);
        rs = s.step(&mut to_s, &mut to_c);
        if rc == ERROR || rs == ERROR {
            break;
        }
        if rc == OK && rs == OK && to_s.is_empty() {
            // the client may still have tickets queued (to_c): leave them to the test
            return Run { c, s, rc, rs, to_c };
        }
    }
    Run { c, s, rc, rs, to_c }
}

fn pair(cc: &Cfg, sc: &Cfg) -> (Side, Side) {
    (
        Side::new(false, cc, b"client-tp"),
        Side::new(true, sc, b"server-tp"),
    )
}

/// One side seals, the other opens; header-protection masks agree.
fn cross(a: &Side, b: &Side, level: u32) {
    let (wa, rb) = (a.key(level, WRITE), b.key(level, READ));
    let hdr = b"\x40\x01\x02\x03";
    let mut buf = b"hello QUIC payload".to_vec();
    let mut tag = [0u8; 16];
    assert_eq!(
        unsafe {
            nbtls_quic_seal(
                a.q,
                wa,
                77,
                hdr.as_ptr(),
                hdr.len(),
                buf.as_mut_ptr(),
                buf.len(),
                tag.as_mut_ptr(),
            )
        },
        OK
    );
    assert_ne!(&buf[..], b"hello QUIC payload");
    buf.extend_from_slice(&tag);
    let mut n = 0;
    let mut forged = buf.clone();
    forged[3] ^= 0x80;
    assert_eq!(
        unsafe {
            nbtls_quic_open(
                b.q,
                rb,
                77,
                hdr.as_ptr(),
                hdr.len(),
                forged.as_mut_ptr(),
                forged.len(),
                &mut n,
            )
        },
        AUTH_FAILED,
        "QK2 forged"
    );
    assert_eq!(
        unsafe {
            nbtls_quic_open(
                b.q,
                rb,
                78,
                hdr.as_ptr(),
                hdr.len(),
                buf.clone().as_mut_ptr(),
                buf.len(),
                &mut n,
            )
        },
        AUTH_FAILED,
        "QK2 wrong pn"
    );
    assert_eq!(
        unsafe {
            nbtls_quic_open(
                b.q,
                rb,
                77,
                hdr.as_ptr(),
                hdr.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut n,
            )
        },
        OK,
        "after a forgery the key still works"
    );
    assert_eq!(&buf[..n], b"hello QUIC payload");
    let sample = [0x5au8; 16];
    let (mut ma, mut mb) = ([0u8; 5], [0u8; 5]);
    assert_eq!(
        unsafe { nbtls_quic_hp_mask(a.q, wa, sample.as_ptr(), ma.as_mut_ptr()) },
        OK
    );
    assert_eq!(
        unsafe { nbtls_quic_hp_mask(b.q, rb, sample.as_ptr(), mb.as_mut_ptr()) },
        OK
    );
    assert_eq!(ma, mb);
    assert_eq!(a.info(wa).unwrap().suite, b.info(rb).unwrap().suite);
}

// -----------------------------------------------------------------------------------

#[test]
fn b1_b2_features() {
    assert_eq!(unsafe { nbtls_features() } & FEATURE_QUIC, FEATURE_QUIC);
    assert_eq!(unsafe { nbtls_quic_abi_version() }, 1);
}

/// QS1/QS2/QS7/QK2 over suites × groups: handshake completes, every level's
/// keys pair up both ways, transport parameters arrive.
#[test]
fn qs_handshake_suites_by_groups() {
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ] {
        for groups in ["X25519", "X25519MLKEM768", "SecP384r1MLKEM1024"] {
            let cfg = Cfg {
                suites: Some(suite),
                groups: Some(groups),
                ..Default::default()
            };
            let (c, s) = pair(&cfg, &cfg);
            assert_eq!(
                unsafe { nbtls_quic_group(c.q) },
                0,
                "QG1: before the handshake"
            );
            let r = run(c, s);
            assert_eq!(
                (r.rc, r.rs),
                (OK, OK),
                "{suite} {groups}: {} / {}",
                r.c.err(),
                r.s.err()
            );
            for level in [INITIAL, HANDSHAKE, APPLICATION] {
                cross(&r.c, &r.s, level);
                cross(&r.s, &r.c, level);
            }
            let want = match suite {
                "TLS_AES_128_GCM_SHA256" => 0x1301,
                "TLS_AES_256_GCM_SHA384" => 0x1302,
                _ => 0x1303,
            };
            assert_eq!(r.c.info(r.c.key(APPLICATION, WRITE)).unwrap().suite, want);
            // QG1: the same codepoint on both qsessions
            let g = match groups {
                "X25519" => 29,
                "X25519MLKEM768" => 4588,
                _ => 4589,
            };
            assert_eq!(
                unsafe { (nbtls_quic_group(r.c.q), nbtls_quic_group(r.s.q)) },
                (g, g),
                "{suite} {groups}"
            );
            let mut tp = [0u8; 64];
            let mut n = 0;
            assert_eq!(
                unsafe {
                    nbtls_quic_peer_transport_params(r.s.q, tp.as_mut_ptr(), tp.len(), &mut n)
                },
                OK
            );
            assert_eq!(&tp[..n], b"client-tp");
            assert_eq!(
                unsafe { nbtls_quic_peer_transport_params(r.c.q, tp.as_mut_ptr(), 3, &mut n) },
                SHORT_BUFFER
            );
            assert_eq!(n, 9);
            // QS6: no EARLY keys
            assert!(r.c.keys.iter().chain(&r.s.keys).all(|(_, i)| i.level != 1));
        }
    }
}

/// HRR: client's first share X25519, server only SecP384r1MLKEM1024.
#[test]
fn qx2_hello_retry() {
    let (c, s) = pair(
        &Cfg {
            groups: Some("X25519:SecP384r1MLKEM1024"),
            ..Default::default()
        },
        &Cfg {
            groups: Some("SecP384r1MLKEM1024"),
            ..Default::default()
        },
    );
    let r = run(c, s);
    assert_eq!((r.rc, r.rs), (OK, OK), "{} / {}", r.c.err(), r.s.err());
    cross(&r.c, &r.s, APPLICATION);
}

/// QK1/QK3/QK4: ids are never 0; retired, unknown and foreign ids are MISUSE
/// and touch no buffer.
#[test]
fn qk3_stale_and_foreign_ids() {
    let r = run_default();
    let (c, s) = (&r.c, &r.s);
    assert!(c.keys.iter().all(|(id, _)| *id != 0));
    let w = c.key(HANDSHAKE, WRITE);
    let mut buf = [7u8; 32];
    let mut tag = [9u8; 16];
    assert_eq!(unsafe { nbtls_quic_retire(c.q, w) }, OK);
    assert_eq!(unsafe { nbtls_quic_retire(c.q, w) }, MISUSE, "retire twice");
    for id in [w, 0, s.key(HANDSHAKE, WRITE), u64::MAX] {
        assert_eq!(
            unsafe {
                nbtls_quic_seal(
                    c.q,
                    id,
                    1,
                    std::ptr::null(),
                    0,
                    buf.as_mut_ptr(),
                    buf.len(),
                    tag.as_mut_ptr(),
                )
            },
            MISUSE,
            "id {id:#x}"
        );
        assert_eq!(buf, [7u8; 32]);
        assert_eq!(tag, [9u8; 16]);
        assert_eq!(c.info(id), Err(MISUSE));
    }
    // direction is checked: sealing with a read key, opening with a write key
    let rk = c.key(APPLICATION, READ);
    assert_eq!(
        unsafe {
            nbtls_quic_seal(
                c.q,
                rk,
                1,
                std::ptr::null(),
                0,
                buf.as_mut_ptr(),
                buf.len(),
                tag.as_mut_ptr(),
            )
        },
        MISUSE
    );
    // set_initial again (Retry): previous Initial ids are retired
    let (old_tx, old_rx) = c.initial;
    let (mut tx, mut rx) = (0, 0);
    assert_eq!(
        unsafe { nbtls_quic_set_initial(c.q, 1, b"newdcid".as_ptr(), 7, &mut tx, &mut rx) },
        OK
    );
    assert_eq!(c.info(old_tx), Err(MISUSE));
    assert_eq!(c.info(old_rx), Err(MISUSE));
    assert_eq!(c.info(tx).unwrap().level, INITIAL);
}

fn run_default() -> Run {
    let (c, s) = pair(&Cfg::default(), &Cfg::default());
    let r = run(c, s);
    assert_eq!((r.rc, r.rs), (OK, OK), "{} / {}", r.c.err(), r.s.err());
    r
}

/// QK5: key update on both sides agrees; generation counts; HP key unchanged;
/// only APPLICATION keys update.
#[test]
fn qk5_key_update() {
    let r = run_default();
    let (mut c, mut s) = (r.c, r.s);
    for _ in 0..3 {
        let (mut cw, mut sr) = (0, 0);
        assert_eq!(
            unsafe { nbtls_quic_key_update(c.q, c.key(APPLICATION, WRITE), &mut cw) },
            OK
        );
        assert_eq!(
            unsafe { nbtls_quic_key_update(s.q, s.key(APPLICATION, READ), &mut sr) },
            OK
        );
        let (ci, si) = (c.info(cw).unwrap(), s.info(sr).unwrap());
        assert_eq!(ci.generation, si.generation);
        c.keys.push((cw, ci));
        s.keys.push((sr, si));
        cross(&c, &s, APPLICATION);
    }
    assert_eq!(c.info(c.key(APPLICATION, WRITE)).unwrap().generation, 3);
    let mut x = 0;
    assert_eq!(
        unsafe { nbtls_quic_key_update(c.q, c.key(HANDSHAKE, WRITE), &mut x) },
        MISUSE
    );
}

/// QS2: CRYPTO bytes are not handed out while new keys wait.
#[test]
fn qs2_keys_before_crypto() {
    let (c, s) = pair(&Cfg::default(), &Cfg::default());
    assert_eq!(unsafe { nbtls_quic_handshake(c.q) }, WANT_DATA);
    let mut out = VecDeque::new();
    let mut cc = c;
    cc.collect(&mut out); // ClientHello
    let (l, ch) = out.pop_front().unwrap();
    assert_eq!(l, INITIAL);
    assert!(out.is_empty());
    assert_eq!(
        unsafe { nbtls_quic_provide(s.q, INITIAL, ch.as_ptr(), ch.len()) },
        OK
    );
    assert_eq!(unsafe { nbtls_quic_handshake(s.q) }, WANT_DATA);
    let mut level = 0;
    let mut buf = [0u8; 4096];
    let mut n = 0;
    assert_eq!(
        unsafe { nbtls_quic_take_crypto(s.q, &mut level, buf.as_mut_ptr(), buf.len(), &mut n) },
        MISUSE,
        "keys are waiting"
    );
    let mut id = 0;
    while {
        assert_eq!(unsafe { nbtls_quic_take_key(s.q, &mut id) }, OK);
        id != 0
    } {}
    assert_eq!(
        unsafe { nbtls_quic_take_crypto(s.q, &mut level, buf.as_mut_ptr(), buf.len(), &mut n) },
        OK
    );
    assert_eq!((level, n > 0), (INITIAL, true), "ServerHello first");
}

/// QS3 / QM3 / QO3.
#[test]
fn qs3_qm3_provide_rules() {
    let (c, s) = pair(&Cfg::default(), &Cfg::default());
    let b = [0u8; 16];
    assert_eq!(
        unsafe { nbtls_quic_provide(s.q, HANDSHAKE, b.as_ptr(), b.len()) },
        MISUSE,
        "not readable yet"
    );
    let big = vec![0u8; 64 * 1024];
    assert_eq!(
        unsafe { nbtls_quic_provide(s.q, INITIAL, big.as_ptr(), big.len()) },
        OK
    );
    assert_eq!(
        unsafe { nbtls_quic_provide(s.q, INITIAL, b.as_ptr(), 1) },
        BUFFER_EXCEEDED
    );
    // transport params must be set before the first drive; afterwards MISUSE
    assert_eq!(unsafe { nbtls_quic_handshake(c.q) }, WANT_DATA);
    assert_eq!(
        unsafe { nbtls_quic_set_transport_params(c.q, b.as_ptr(), 1) },
        MISUSE
    );
    let ssl = Ssl::new(&ctx(false, &Cfg::default())).unwrap();
    let q = unsafe { nbtls_quic_new(ssl.as_ptr().cast(), CLIENT, 0) };
    assert_eq!(unsafe { nbtls_quic_handshake(q) }, MISUSE, "QO3");
    unsafe { nbtls_quic_free(q) };
}

/// QS5: a failed handshake reports the alert; keys keep working (to protect
/// CONNECTION_CLOSE); FAILED is sticky.
#[test]
fn qs5_alert_and_failed_state() {
    let (c, s) = pair(
        &Cfg {
            verify_peer: true,
            ..Default::default()
        },
        &Cfg::default(),
    );
    let r = run(c, s);
    assert_eq!(r.rc, ERROR);
    assert_eq!(
        unsafe { nbtls_quic_alert(r.c.q) },
        48,
        "unknown_ca: {}",
        r.c.err()
    );
    assert!(!r.c.err().is_empty());
    assert_eq!(unsafe { nbtls_quic_handshake(r.c.q) }, ERROR);
    let b = [0u8; 4];
    assert_eq!(
        unsafe { nbtls_quic_provide(r.c.q, HANDSHAKE, b.as_ptr(), b.len()) },
        ERROR
    );
    cross(&r.c, &r.s, HANDSHAKE); // still usable
    assert_eq!(unsafe { nbtls_quic_alert(r.s.q) }, -1);
}

/// QS4: post-handshake CRYPTO (tickets) processed by the drive call.
#[test]
fn qs4_tickets() {
    let n = Arc::new(AtomicUsize::new(0));
    let (c, s) = pair(
        &Cfg {
            tickets: Some(n.clone()),
            ..Default::default()
        },
        &Cfg::default(),
    );
    let mut r = run(c, s);
    assert_eq!((r.rc, r.rs), (OK, OK));
    let mut sink = VecDeque::new();
    let mut to_c = std::mem::take(&mut r.to_c);
    assert!(
        to_c.iter().all(|(l, _)| *l == APPLICATION) && !to_c.is_empty(),
        "tickets pending"
    );
    assert_eq!(r.c.step(&mut to_c, &mut sink), OK);
    assert!(to_c.is_empty());
    assert!(n.load(Ordering::SeqCst) >= 1, "ticket reached the client");
}

/// QM1: preconditions fail with nothing changed.
#[test]
fn qm1_preconditions() {
    let flags_bad = Ssl::new(&ctx(false, &Cfg::default())).unwrap();
    assert!(unsafe { nbtls_quic_new(flags_bad.as_ptr().cast(), CLIENT, 1) }.is_null());
    assert!(unsafe { nbtls_quic_new(flags_bad.as_ptr().cast(), 7, 0) }.is_null());
    // a BIO already attached
    let (sock, _peer) = common::tcp_pair();
    let with_bio = Ssl::new(&ctx(false, &Cfg::default())).unwrap();
    assert_eq!(
        unsafe { SSL_set_fd(with_bio.as_ptr(), std::os::fd::AsRawFd::as_raw_fd(&sock)) },
        1
    );
    assert!(unsafe { nbtls_quic_new(with_bio.as_ptr().cast(), CLIENT, 0) }.is_null());
    // no suite nbtls can protect packets with
    let ccm = Ssl::new(&ctx(
        false,
        &Cfg {
            suites: Some("TLS_AES_128_CCM_SHA256"),
            ..Default::default()
        },
    ))
    .unwrap();
    assert!(unsafe { nbtls_quic_new(ccm.as_ptr().cast(), CLIENT, 0) }.is_null());
    // the untouched SSLs are still usable by nbtls afterwards
    let q = unsafe { nbtls_quic_new(flags_bad.as_ptr().cast(), CLIENT, 0) };
    assert!(!q.is_null());
    unsafe { nbtls_quic_free(q) };
    // QX1: CCM is dropped, the others kept in the caller's order
    let (c, s) = pair(
        &Cfg {
            suites: Some("TLS_AES_128_CCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"),
            ..Default::default()
        },
        &Cfg::default(),
    );
    let r = run(c, s);
    assert_eq!((r.rc, r.rs), (OK, OK));
    assert_eq!(r.c.info(r.c.key(APPLICATION, WRITE)).unwrap().suite, 0x1303);
}

/// QM5: after nbtls_quic_free the caller's SSL reference does not reach freed
/// memory: OpenSSL I/O on it fails cleanly.
#[test]
fn qm5_caller_ref_after_free() {
    for drive_first in [false, true] {
        let ssl = Ssl::new(&ctx(false, &Cfg::default())).unwrap();
        let q = unsafe { nbtls_quic_new(ssl.as_ptr().cast(), CLIENT, 0) };
        assert!(!q.is_null());
        let tp = b"tp-bytes";
        assert_eq!(
            unsafe { nbtls_quic_set_transport_params(q, tp.as_ptr(), tp.len()) },
            OK
        );
        if drive_first {
            assert_eq!(unsafe { nbtls_quic_handshake(q) }, WANT_DATA);
        }
        unsafe { nbtls_quic_free(q) };
        let r = unsafe { SSL_do_handshake(ssl.as_ptr()) };
        assert_ne!(r, 1, "handshake must not proceed");
        let _ = openssl::error::ErrorStack::get();
        drop(ssl); // frees the link (ex_data) with the SSL
    }
}

/// QK6 standalone: an Initial packet built with a qsession's Initial keys is
/// read by nbtls_quic_initial_open (dcid from the packet).
#[test]
fn qk6_initial_open() {
    let c = Side::new(false, &Cfg::default(), b"tp");
    let tx = c.initial.0;
    // long header: Initial, v1, DCID, SCID 0, token 0, length, pn (2 bytes)
    let payload = vec![0x06u8; 1100]; // CRYPTO-ish filler
    let pn: u64 = 0x1234;
    let mut hdr = vec![0xc1u8, 0, 0, 0, 1, DCID.len() as u8];
    hdr.extend_from_slice(DCID);
    hdr.push(0); // SCID len
    hdr.push(0); // token len
    let length = 2 + payload.len() + 16;
    hdr.extend_from_slice(&[0x40 | (length >> 8) as u8, length as u8]);
    let pn_off = hdr.len();
    hdr.extend_from_slice(&(pn as u16).to_be_bytes());
    let mut body = payload.clone();
    let mut tag = [0u8; 16];
    assert_eq!(
        unsafe {
            nbtls_quic_seal(
                c.q,
                tx,
                pn,
                hdr.as_ptr(),
                hdr.len(),
                body.as_mut_ptr(),
                body.len(),
                tag.as_mut_ptr(),
            )
        },
        OK
    );
    let mut pkt = hdr.clone();
    pkt.extend_from_slice(&body);
    pkt.extend_from_slice(&tag);
    let mut mask = [0u8; 5];
    assert_eq!(
        unsafe { nbtls_quic_hp_mask(c.q, tx, pkt[pn_off + 4..].as_ptr(), mask.as_mut_ptr()) },
        OK
    );
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_off] ^= mask[1];
    pkt[pn_off + 1] ^= mask[2];
    pkt.extend_from_slice(b"coalesced-next");
    let mut wire = pkt.clone();
    let mut info = InitialInfo::default();
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                1,
                std::ptr::null(),
                0,
                CLIENT,
                wire.as_mut_ptr(),
                wire.len(),
                &mut info,
            )
        },
        OK
    );
    assert_eq!(
        (info.pn, info.pn_len, info.packet_len),
        (pn, 2, pkt.len() - 14)
    );
    assert_eq!(
        &wire[info.payload_off..info.payload_off + info.payload_len],
        &payload[..]
    );
    // wrong sender keys -> not authentic; wrong version -> MISUSE
    let mut wire = pkt.clone();
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                1,
                std::ptr::null(),
                0,
                SERVER,
                wire.as_mut_ptr(),
                wire.len(),
                &mut info,
            )
        },
        AUTH_FAILED
    );
    let mut wire = pkt.clone();
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                2,
                std::ptr::null(),
                0,
                CLIENT,
                wire.as_mut_ptr(),
                wire.len(),
                &mut info,
            )
        },
        MISUSE
    );
    let mut short = pkt[..20].to_vec();
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                1,
                std::ptr::null(),
                0,
                CLIENT,
                short.as_mut_ptr(),
                short.len(),
                &mut info,
            )
        },
        MISUSE
    );
}

/// QM6 includes queries and queue drains, even for rejected arguments.
#[test]
fn qm6_metadata_and_drains_clear_error_queue() {
    extern "C" {
        fn ERR_new();
        fn ERR_set_error(lib: c_int, reason: c_int, fmt: *const c_char, ...);
    }
    fn check(name: &str, f: impl FnOnce()) {
        unsafe {
            ERR_new();
            ERR_set_error(1, 1, std::ptr::null());
            assert_ne!(
                common::ERR_peek_error(),
                0,
                "test must seed the error queue"
            );
        }
        f();
        assert_eq!(unsafe { common::ERR_peek_error() }, 0, "{name}: QM6");
    }
    let s = Side::new(false, &Cfg::default(), b"tp");
    let mut id = 0;
    let mut n = 0;
    let mut level = 0;
    let mut info = KeyInfo::default();
    let mut buf = [0u8; 16];
    unsafe {
        check("quic_abi_version", || {
            nbtls_quic_abi_version();
        });
        check("take_key", || {
            nbtls_quic_take_key(s.q, &mut id);
        });
        check("take_crypto", || {
            nbtls_quic_take_crypto(s.q, &mut level, buf.as_mut_ptr(), buf.len(), &mut n);
        });
        check("peer_transport_params", || {
            nbtls_quic_peer_transport_params(s.q, buf.as_mut_ptr(), buf.len(), &mut n);
        });
        check("alert", || {
            nbtls_quic_alert(s.q);
        });
        check("last_error", || {
            nbtls_quic_last_error(s.q, buf.as_mut_ptr().cast(), buf.len());
        });
        check("get_key_info", || {
            nbtls_quic_get_key_info(s.q, s.initial.0, &mut info);
        });
        check("retire", || {
            nbtls_quic_retire(s.q, s.initial.0);
        });
        check("take_key(null)", || {
            nbtls_quic_take_key(std::ptr::null_mut(), &mut id);
        });
    }
}

/// QM3/QS7: an empty transport parameter blob is distinct from not yet received.
#[test]
fn qs7_empty_transport_params() {
    let cfg = Cfg::default();
    let r = run(Side::new(false, &cfg, b""), Side::new(true, &cfg, b""));
    assert_eq!((r.rc, r.rs), (OK, OK), "{} / {}", r.c.err(), r.s.err());
    for q in [r.c.q, r.s.q] {
        let mut n = usize::MAX;
        assert_eq!(
            unsafe { nbtls_quic_peer_transport_params(q, std::ptr::null_mut(), 0, &mut n) },
            OK
        );
        assert_eq!(n, 0);
    }
}
