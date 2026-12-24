// SPDX-License-Identifier: BSD-2-Clause
//! QA1–QA12: what the QUIC part of nbtls (CONTRACT-quic.md, draft) assumes about
//! OpenSSL's third-party QUIC TLS API (`SSL_set_quic_tls_cbs`, OpenSSL ≥ 3.5),
//! checked against the real libssl. No nbtls code is involved: this file plays
//! the "QUIC stack" itself (CRYPTO bytes moved in memory between two SSLs).
//! If one of these fails, the contract draft is wrong, not nbtls.

mod common;

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use foreign_types::ForeignType;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslSessionCacheMode, SslVerifyMode, SslVersion,
};
use openssl_sys as ffi;

// ---- OpenSSL 3.5 QUIC TLS API (not in openssl-sys 0.9.118) ----

#[repr(C)]
struct Dispatch {
    id: c_int,
    f: Option<unsafe extern "C" fn()>,
}

const CRYPTO_SEND: c_int = 2001;
const CRYPTO_RECV_RCD: c_int = 2002;
const CRYPTO_RELEASE_RCD: c_int = 2003;
const YIELD_SECRET: c_int = 2004;
const GOT_TRANSPORT_PARAMS: c_int = 2005;
const ALERT: c_int = 2006;

const NONE: u32 = 0;
const HANDSHAKE: u32 = 2;
const APPLICATION: u32 = 3;

extern "C" {
    fn SSL_set_quic_tls_cbs(s: *mut ffi::SSL, d: *const Dispatch, arg: *mut c_void) -> c_int;
    fn SSL_set_quic_tls_transport_params(s: *mut ffi::SSL, p: *const u8, len: usize) -> c_int;
    fn SSL_get_pending_cipher(s: *const ffi::SSL) -> *const ffi::SSL_CIPHER;
    fn SSL_get_ciphers(s: *const ffi::SSL) -> *mut ffi::OPENSSL_STACK;
    fn SSL_CIPHER_get_protocol_id(c: *const ffi::SSL_CIPHER) -> u16;
    fn SSL_do_handshake(s: *mut ffi::SSL) -> c_int;
    fn SSL_get_error(s: *const ffi::SSL, ret: c_int) -> c_int;
    fn SSL_get_options(s: *const ffi::SSL) -> u64;
    fn SSL_set_options(s: *mut ffi::SSL, op: u64) -> u64;
    fn ERR_get_error() -> std::ffi::c_ulong;
    fn ERR_error_string_n(e: std::ffi::c_ulong, buf: *mut c_char, len: usize);
}
// SSL_get_min_proto_version is a macro over SSL_ctrl
unsafe fn min_proto(s: *mut ffi::SSL) -> i64 {
    ffi::SSL_ctrl(
        s,
        130, /* SSL_CTRL_GET_MIN_PROTO_VERSION */
        0,
        std::ptr::null_mut(),
    ) as i64
}
const SSL_OP_ENABLE_MIDDLEBOX_COMPAT: u64 = 1 << 20;
const TLS1_3_VERSION: i64 = 0x0304;

fn errors() -> String {
    let mut v = Vec::new();
    loop {
        let e = unsafe { ERR_get_error() };
        if e == 0 {
            return v.join("; ");
        }
        let mut b = [0 as c_char; 256];
        unsafe { ERR_error_string_n(e, b.as_mut_ptr(), b.len()) };
        v.push(
            unsafe { CStr::from_ptr(b.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        );
    }
}

fn cipher_name(c: *const ffi::SSL_CIPHER) -> Option<String> {
    (!c.is_null()).then(|| {
        unsafe { CStr::from_ptr(ffi::SSL_CIPHER_get_name(c)) }
            .to_string_lossy()
            .into_owned()
    })
}

// ---- the test's own "QUIC stack": one endpoint ----

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Send {
        level: u32,
        len: usize,
    },
    Recv {
        level: u32,
        len: usize,
    },
    Release {
        len: usize,
        later_call: bool,
    },
    Yield {
        level: u32,
        write: bool,
        secret_len: usize,
        pending: Option<String>,
        current: Option<String>,
    },
    Params(usize),
    Alert(u8),
}

struct Ep {
    ssl: Ssl,
    log: Vec<Ev>,
    inq: [VecDeque<u8>; 4],
    rlevel: u32,
    wlevel: u32,
    out: Vec<(u32, Vec<u8>)>,
    /// outstanding record (between recv_rcd and release_rcd)
    rcd: Option<(Vec<u8>, u64)>,
    rcd_max: usize,
    call: u64,
    peer_params: Option<Vec<u8>>,
    /// our transport parameters; OpenSSL keeps the pointer (QA5)
    tp: Box<[u8]>,
    violations: Vec<String>,
    recv_calls: usize,
}

unsafe fn ep<'a>(arg: *mut c_void) -> &'a mut Ep {
    &mut *(arg as *mut Ep)
}

unsafe extern "C" fn cb_send(
    _s: *mut ffi::SSL,
    buf: *const u8,
    len: usize,
    consumed: *mut usize,
    arg: *mut c_void,
) -> c_int {
    let e = ep(arg);
    let level = e.wlevel;
    e.log.push(Ev::Send { level, len });
    let data = std::slice::from_raw_parts(buf, len).to_vec();
    match e.out.last_mut() {
        Some((l, v)) if *l == level => v.extend_from_slice(&data),
        _ => e.out.push((level, data)),
    }
    *consumed = len;
    1
}

unsafe extern "C" fn cb_recv(
    _s: *mut ffi::SSL,
    buf: *mut *const u8,
    n: *mut usize,
    arg: *mut c_void,
) -> c_int {
    let e = ep(arg);
    e.recv_calls += 1;
    if e.rcd.is_some() {
        e.violations
            .push("recv_rcd while a record is outstanding".into());
    }
    let q = &mut e.inq[e.rlevel as usize];
    let take = q.len().min(e.rcd_max);
    if take == 0 {
        *buf = std::ptr::null();
        *n = 0;
        return 1;
    }
    let v: Vec<u8> = q.drain(..take).collect();
    e.log.push(Ev::Recv {
        level: e.rlevel,
        len: take,
    });
    *buf = v.as_ptr();
    *n = take;
    e.rcd = Some((v, e.call));
    1
}

unsafe extern "C" fn cb_release(_s: *mut ffi::SSL, n: usize, arg: *mut c_void) -> c_int {
    let e = ep(arg);
    match e.rcd.take() {
        None => e.violations.push("release_rcd without a record".into()),
        Some((v, call)) => {
            if v.len() != n {
                e.violations
                    .push(format!("release_rcd({n}) for a record of {}", v.len()));
            }
            e.log.push(Ev::Release {
                len: n,
                later_call: call != e.call,
            });
        }
    }
    1
}

unsafe extern "C" fn cb_yield(
    s: *mut ffi::SSL,
    level: u32,
    dir: c_int,
    _secret: *const u8,
    len: usize,
    arg: *mut c_void,
) -> c_int {
    let e = ep(arg);
    let write = dir == 1;
    if write {
        e.wlevel = level;
    } else {
        e.rlevel = level;
    }
    e.log.push(Ev::Yield {
        level,
        write,
        secret_len: len,
        pending: cipher_name(SSL_get_pending_cipher(s)),
        current: cipher_name(ffi::SSL_get_current_cipher(s)),
    });
    1
}

unsafe extern "C" fn cb_params(
    _s: *mut ffi::SSL,
    p: *const u8,
    len: usize,
    arg: *mut c_void,
) -> c_int {
    let e = ep(arg);
    e.log.push(Ev::Params(len));
    e.peer_params = Some(std::slice::from_raw_parts(p, len).to_vec());
    1
}

unsafe extern "C" fn cb_alert(_s: *mut ffi::SSL, code: u8, arg: *mut c_void) -> c_int {
    let e = ep(arg);
    e.log.push(Ev::Alert(code));
    1
}

fn f<T>(p: T) -> Option<unsafe extern "C" fn()> {
    assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of::<unsafe extern "C" fn()>()
    );
    Some(unsafe { std::mem::transmute_copy(&p) })
}

fn table() -> Vec<Dispatch> {
    vec![
        Dispatch {
            id: CRYPTO_SEND,
            f: f(cb_send as unsafe extern "C" fn(_, _, _, _, _) -> _),
        },
        Dispatch {
            id: CRYPTO_RECV_RCD,
            f: f(cb_recv as unsafe extern "C" fn(_, _, _, _) -> _),
        },
        Dispatch {
            id: CRYPTO_RELEASE_RCD,
            f: f(cb_release as unsafe extern "C" fn(_, _, _) -> _),
        },
        Dispatch {
            id: YIELD_SECRET,
            f: f(cb_yield as unsafe extern "C" fn(_, _, _, _, _, _) -> _),
        },
        Dispatch {
            id: GOT_TRANSPORT_PARAMS,
            f: f(cb_params as unsafe extern "C" fn(_, _, _, _) -> _),
        },
        Dispatch {
            id: ALERT,
            f: f(cb_alert as unsafe extern "C" fn(_, _, _) -> _),
        },
        Dispatch { id: 0, f: None },
    ]
}

#[derive(Clone, Default)]
struct Cfg {
    suites: Option<&'static str>,
    groups: Option<&'static str>,
    verify_peer: bool,
    tickets: Option<Arc<AtomicUsize>>,
    /// server: present this chain instead of the default EC certificate
    chain: Option<Arc<common::Chain>>,
    /// SSL_CTX_set_max_cert_list (None: OpenSSL's default)
    max_cert_list: Option<usize>,
}

fn ctx(server: bool, c: &Cfg) -> SslContext {
    let mut b: SslContextBuilder = if server {
        let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
        if let Some(ch) = &c.chain {
            ch.install(&mut b);
        } else {
            let (key, cert) = common::cert();
            b.set_private_key(&key).unwrap();
            b.set_certificate(&cert).unwrap();
        }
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
    if let Some(n) = c.max_cert_list {
        common::set_max_cert_list(&mut b, n);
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

impl Ep {
    /// Role first, then the callbacks (QA12), then transport parameters.
    fn new(server: bool, c: &Cfg, tp: &[u8]) -> Box<Ep> {
        let mut ssl = Ssl::new(&ctx(server, c)).unwrap();
        if server {
            ssl.set_accept_state();
        } else {
            ssl.set_connect_state();
        }
        let mut e = Box::new(Ep {
            ssl,
            log: vec![],
            inq: Default::default(),
            rlevel: NONE,
            wlevel: NONE,
            out: vec![],
            rcd: None,
            rcd_max: usize::MAX,
            call: 0,
            peer_params: None,
            tp: tp.into(),
            violations: vec![],
            recv_calls: 0,
        });
        let t = table();
        let arg = (&mut *e as *mut Ep).cast();
        assert_eq!(
            unsafe { SSL_set_quic_tls_cbs(e.ssl.as_ptr(), t.as_ptr(), arg) },
            1,
            "{}",
            errors()
        );
        assert_eq!(
            unsafe { SSL_set_quic_tls_transport_params(e.ssl.as_ptr(), e.tp.as_ptr(), e.tp.len()) },
            1
        );
        e
    }

    /// One drive call: SSL_do_handshake. Returns (ret, SSL_get_error).
    fn drive(&mut self) -> (c_int, c_int) {
        self.call += 1;
        let r = unsafe { SSL_do_handshake(self.ssl.as_ptr()) };
        let e = if r == 1 {
            ffi::SSL_ERROR_NONE
        } else {
            unsafe { SSL_get_error(self.ssl.as_ptr(), r) }
        };
        (r, e)
    }

    /// Post-handshake processing: SSL_read_ex with length 0 (QA8).
    fn read0(&mut self) -> (c_int, c_int) {
        self.call += 1;
        let mut n = 0usize;
        let mut b = [0u8; 1];
        let r = unsafe { ffi::SSL_read_ex(self.ssl.as_ptr(), b.as_mut_ptr().cast(), 0, &mut n) };
        let e = if r == 1 {
            ffi::SSL_ERROR_NONE
        } else {
            unsafe { SSL_get_error(self.ssl.as_ptr(), r) }
        };
        (r, e)
    }

    fn deliver_to(&mut self, peer: &mut Ep) -> usize {
        let mut n = 0;
        for (level, data) in self.out.drain(..) {
            n += data.len();
            peer.inq[level as usize].extend(data);
        }
        n
    }

    fn negotiated(&self) -> Option<String> {
        cipher_name(unsafe { ffi::SSL_get_current_cipher(self.ssl.as_ptr()) })
    }
}

struct Run {
    c: Box<Ep>,
    s: Box<Ep>,
    ok: bool,
    /// drive calls of the client in which it sent INITIAL bytes
    client_initial_calls: Vec<u64>,
    last: ((c_int, c_int), (c_int, c_int)),
}

/// Pump both endpoints until both are done, one fails, or nothing moves.
fn run(c: Box<Ep>, s: Box<Ep>) -> Run {
    let mut c = c;
    let mut s = s;
    let mut client_initial_calls = vec![];
    let mut last = ((0, 0), (0, 0));
    for _ in 0..64 {
        let before = c
            .log
            .iter()
            .filter(|e| matches!(e, Ev::Send { level: NONE, .. }))
            .count();
        let rc = c.drive();
        if c.log
            .iter()
            .filter(|e| matches!(e, Ev::Send { level: NONE, .. }))
            .count()
            > before
        {
            client_initial_calls.push(c.call);
        }
        let moved_c = c.deliver_to(&mut s);
        let rs = s.drive();
        let moved_s = s.deliver_to(&mut c);
        last = (rc, rs);
        let failed = |(r, e): (c_int, c_int)| r != 1 && e != ffi::SSL_ERROR_WANT_READ;
        if failed(rc) || failed(rs) {
            return Run {
                c,
                s,
                ok: false,
                client_initial_calls,
                last,
            };
        }
        if rc.0 == 1 && rs.0 == 1 && moved_c == 0 && moved_s == 0 {
            // let the client consume what is left (e.g. tickets) without failing
            return Run {
                c,
                s,
                ok: true,
                client_initial_calls,
                last,
            };
        }
    }
    panic!("no progress: {last:?}");
}

fn pair(cfg_c: &Cfg, cfg_s: &Cfg) -> (Box<Ep>, Box<Ep>) {
    (
        Ep::new(false, cfg_c, b"client-tp"),
        Ep::new(true, cfg_s, b"server-tp"),
    )
}

// ---------------------------------------------------------------------------

/// QA1: crypto_recv_rcd returning 1 with 0 bytes = "no data yet": WANT_READ,
/// not fatal, and OpenSSL asks again on the next call.
#[test]
fn qa1_empty_record_is_want_read() {
    let (_c, mut s) = pair(&Cfg::default(), &Cfg::default());
    for i in 1..=3 {
        let (r, e) = s.drive();
        assert_eq!(
            (r, e),
            (-1, ffi::SSL_ERROR_WANT_READ),
            "call {i}: {}",
            errors()
        );
        assert_eq!(s.recv_calls, i, "recv_rcd asked once per call");
    }
    assert!(s.log.iter().all(|e| !matches!(e, Ev::Alert(_))));
    assert_eq!(errors(), "", "error queue after WANT_READ");
}

/// QA2 + QA7: a level's write secret is yielded before any CRYPTO byte of that
/// level is sent; bytes sent before any yield are INITIAL (level NONE). The read
/// side: strict routing by the latest read level completes the handshake.
#[test]
fn qa2_qa7_secret_before_data_per_level() {
    let r = run_default();
    assert!(r.ok, "{:?} {}", r.last, errors());
    for (name, e) in [("client", &r.c), ("server", &r.s)] {
        let mut written = [true, false, false, false];
        for ev in &e.log {
            match ev {
                Ev::Yield {
                    level, write: true, ..
                } => written[*level as usize] = true,
                Ev::Send { level, .. } => assert!(
                    written[*level as usize],
                    "{name}: send at {level} before its write secret: {:?}",
                    e.log
                ),
                _ => {}
            }
        }
        let first_send = e.log.iter().position(|x| matches!(x, Ev::Send { .. }));
        let first_yield = e.log.iter().position(|x| matches!(x, Ev::Yield { .. }));
        if name == "client" {
            assert!(
                first_send < first_yield,
                "client: ClientHello precedes every secret"
            );
            assert!(matches!(
                e.log[first_send.unwrap()],
                Ev::Send { level: NONE, .. }
            ));
        }
        assert!(e.violations.is_empty(), "{name}: {:?}", e.violations);
        // every level used both ways (no 0-RTT: EARLY never)
        for lv in [HANDSHAKE, APPLICATION] {
            for w in [true, false] {
                assert!(e.log.iter().any(|x| matches!(x, Ev::Yield { level, write, .. } if *level == lv && *write == w)), "{name}: missing {lv}/{w}");
            }
        }
        assert!(
            !e.log
                .iter()
                .any(|x| matches!(x, Ev::Yield { level: 1, .. })),
            "{name}: EARLY yielded"
        );
    }
}

fn run_default() -> Run {
    let (c, s) = pair(&Cfg::default(), &Cfg::default());
    run(c, s)
}

/// QA3: inside yield_secret the negotiated suite is identifiable from the SSL.
/// Which getter works (pending vs current) is what this pins.
#[test]
fn qa3_cipher_known_at_yield() {
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ] {
        let cfg = Cfg {
            suites: Some(suite),
            ..Default::default()
        };
        let (c, s) = pair(&cfg, &cfg);
        let r = run(c, s);
        assert!(r.ok, "{suite}: {:?} {}", r.last, errors());
        for (name, e) in [("client", &r.c), ("server", &r.s)] {
            assert_eq!(e.negotiated().as_deref(), Some(suite));
            for ev in &e.log {
                if let Ev::Yield {
                    level,
                    write,
                    secret_len,
                    pending,
                    current,
                } = ev
                {
                    let want_len = if suite.ends_with("SHA384") { 48 } else { 32 };
                    assert_eq!(*secret_len, want_len, "{name} {suite} {level}/{write}");
                    println!("{suite} {name} level {level} write {write}: pending={pending:?} current={current:?}");
                    assert_eq!(
                        pending.as_deref(),
                        Some(suite),
                        "{name} {suite} {level}/{write}: pending cipher"
                    );
                }
            }
        }
    }
}

/// QA4: a fatal handshake error calls `alert` before the failing return, and no
/// crypto_send follows the alert.
#[test]
fn qa4_alert_then_nothing() {
    // client verifies and does not trust the self-signed server certificate
    let (c, s) = pair(
        &Cfg {
            verify_peer: true,
            ..Default::default()
        },
        &Cfg::default(),
    );
    let r = run(c, s);
    assert!(!r.ok);
    let alerts: Vec<_> =
        r.c.log
            .iter()
            .enumerate()
            .filter(|(_, e)| matches!(e, Ev::Alert(_)))
            .collect();
    assert_eq!(alerts.len(), 1, "{:?}", r.c.log);
    println!("client alert: {:?}, last {:?}", alerts[0].1, r.last);
    assert!(
        r.c.log[alerts[0].0..]
            .iter()
            .all(|e| !matches!(e, Ev::Send { .. })),
        "send after alert: {:?}",
        r.c.log
    );
    assert_eq!(r.last.0 .1, ffi::SSL_ERROR_SSL);
    let _ = errors();

    // server receives garbage as ClientHello
    let (_c, mut s) = pair(&Cfg::default(), &Cfg::default());
    s.inq[0].extend([0x01, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    let (rr, e) = s.drive();
    println!("server on garbage: ret {rr} err {e} log {:?}", s.log);
    assert_eq!(e, ffi::SSL_ERROR_SSL);
    assert!(s.log.iter().any(|e| matches!(e, Ev::Alert(_))));
    assert!(!s.log.iter().any(|e| matches!(e, Ev::Send { .. })));
    let _ = errors();
}

/// QA5: OpenSSL keeps the caller's pointer to the transport parameters (no copy)
/// until they are sent; after that, setting them again fails.
#[test]
fn qa5_transport_params_are_referenced() {
    let (mut c, s) = pair(&Cfg::default(), &Cfg::default());
    c.tp.copy_from_slice(b"CHANGED!!"); // same length, after SSL_set_quic_tls_transport_params
    let r = run(c, s);
    assert!(r.ok);
    assert_eq!(
        r.s.peer_params.as_deref(),
        Some(&b"CHANGED!!"[..]),
        "OpenSSL copied the params at set time"
    );
    assert_eq!(r.c.peer_params.as_deref(), Some(&b"server-tp"[..]));
    let again = unsafe { SSL_set_quic_tls_transport_params(r.c.ssl.as_ptr(), b"x".as_ptr(), 1) };
    assert_eq!(again, 0, "set after consumed");
    let _ = errors();
}

/// QA6: one record outstanding at a time, released with its full size; any
/// split of the CRYPTO stream works. Also measured: whether a record can stay
/// unreleased across drive calls (nbtls must then keep its buffer in place).
#[test]
fn qa6_records_one_at_a_time_any_split() {
    for max in [1usize, 7, 100, 1000, usize::MAX] {
        let (mut c, mut s) = pair(&Cfg::default(), &Cfg::default());
        c.rcd_max = max;
        s.rcd_max = max;
        let r = run(c, s);
        assert!(r.ok, "split {max}: {:?} {}", r.last, errors());
        for (name, e) in [("client", &r.c), ("server", &r.s)] {
            assert!(
                e.violations.is_empty(),
                "split {max} {name}: {:?}",
                e.violations
            );
            let recvs = e
                .log
                .iter()
                .filter(|x| matches!(x, Ev::Recv { .. }))
                .count();
            let rels = e
                .log
                .iter()
                .filter(|x| matches!(x, Ev::Release { .. }))
                .count();
            let across = e
                .log
                .iter()
                .filter(|x| {
                    matches!(
                        x,
                        Ev::Release {
                            later_call: true,
                            ..
                        }
                    )
                })
                .count();
            println!("split {max} {name}: {recvs} records, {rels} released, {across} released in a later call, outstanding at end: {}", e.rcd.is_some());
            assert_eq!(recvs, rels + e.rcd.is_some() as usize);
        }
    }
}

/// QA8: after the handshake, SSL_read_ex(len 0) processes post-handshake CRYPTO
/// (NewSessionTicket) via the callbacks without needing application data.
#[test]
fn qa8_tickets_after_handshake() {
    let n = Arc::new(AtomicUsize::new(0));
    let cc = Cfg {
        tickets: Some(n.clone()),
        ..Default::default()
    };
    let (c, s) = pair(&cc, &Cfg::default());
    let mut r = run(c, s);
    assert!(r.ok);
    let pending = r.c.inq[APPLICATION as usize].len();
    println!(
        "client: {pending} APPLICATION-level bytes after the handshake, tickets so far {}",
        n.load(Ordering::SeqCst)
    );
    let mut res = vec![];
    for _ in 0..4 {
        res.push(r.c.read0());
    }
    println!(
        "read0 results: {res:?}, tickets {}",
        n.load(Ordering::SeqCst)
    );
    assert!(n.load(Ordering::SeqCst) >= 1, "ticket processed");
    assert_eq!(r.c.inq[APPLICATION as usize].len(), 0, "all consumed");
    assert!(
        res.iter()
            .all(|(rr, e)| *rr == 1 || *e == ffi::SSL_ERROR_WANT_READ),
        "{res:?} {}",
        errors()
    );
}

/// QA9: effects of SSL_set_quic_tls_cbs on the SSL: minimum version TLS 1.3,
/// middlebox compat off, a (null) BIO attached; failure modes.
#[test]
fn qa9_set_cbs_effects() {
    let ssl = Ssl::new(&ctx(true, &Cfg::default())).unwrap();
    let p = ssl.as_ptr();
    unsafe {
        ffi::SSL_ctrl(
            p,
            123, /* SSL_CTRL_SET_MIN_PROTO_VERSION */
            0x0301,
            std::ptr::null_mut(),
        );
        SSL_set_options(p, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        assert!(ffi::SSL_get_rbio(p).is_null());
        let t = table();
        let mut dummy = 0u8;
        assert_eq!(
            SSL_set_quic_tls_cbs(p, t.as_ptr(), (&mut dummy as *mut u8).cast()),
            1
        );
        println!(
            "after: min {:#x} opts&compat {} rbio {:?}",
            min_proto(p),
            SSL_get_options(p) & SSL_OP_ENABLE_MIDDLEBOX_COMPAT,
            ffi::SSL_get_rbio(p)
        );
        assert_eq!(min_proto(p), TLS1_3_VERSION);
        assert_eq!(SSL_get_options(p) & SSL_OP_ENABLE_MIDDLEBOX_COMPAT, 0);
        assert!(!ffi::SSL_get_rbio(p).is_null(), "a BIO is attached");
    }

    // incomplete table: fails; which callbacks stick?
    let ssl = Ssl::new(&ctx(true, &Cfg::default())).unwrap();
    let p = ssl.as_ptr();
    unsafe {
        let partial = [
            Dispatch {
                id: CRYPTO_SEND,
                f: f(cb_send as unsafe extern "C" fn(_, _, _, _, _) -> _),
            },
            Dispatch { id: 0, f: None },
        ];
        let mut dummy = 0u8;
        assert_eq!(
            SSL_set_quic_tls_cbs(p, partial.as_ptr(), (&mut dummy as *mut u8).cast()),
            0
        );
        println!(
            "incomplete table: {} ; rbio after failure {:?}, min {:#x}",
            errors(),
            ffi::SSL_get_rbio(p),
            min_proto(p)
        );
        assert!(
            ffi::SSL_get_rbio(p).is_null(),
            "failure before configure: no BIO"
        );
    }
}

/// QA10: hybrid post-quantum groups. ClientHello size, split records, HRR.
#[test]
fn qa10_mlkem_groups() {
    for g in ["X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"] {
        let cfg = Cfg {
            groups: Some(g),
            ..Default::default()
        };
        let (mut c, mut s) = pair(&cfg, &cfg);
        c.rcd_max = 512;
        s.rcd_max = 512;
        let r = run(c, s);
        assert!(r.ok, "{g}: {:?} {}", r.last, errors());
        let ch: usize =
            r.c.log
                .iter()
                .filter_map(|e| match e {
                    Ev::Send { level: NONE, len } => Some(*len),
                    _ => None,
                })
                .sum();
        let cert_flight: usize =
            r.s.log
                .iter()
                .filter_map(|e| match e {
                    Ev::Send {
                        level: HANDSHAKE,
                        len,
                    } => Some(*len),
                    _ => None,
                })
                .sum();
        println!(
            "{g}: client INITIAL {ch} B in {:?} sends, server HANDSHAKE {cert_flight} B",
            r.c.log
                .iter()
                .filter(|e| matches!(e, Ev::Send { level: NONE, .. }))
                .count()
        );
        if g != "X25519" {
            assert!(ch > 1200, "{g}: ClientHello {ch} B");
        }
    }
    // HRR: client's first share is X25519, server accepts only the hybrid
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
    assert!(r.ok, "HRR: {:?} {}", r.last, errors());
    println!(
        "HRR: client sent INITIAL in calls {:?}",
        r.client_initial_calls
    );
    assert!(r.client_initial_calls.len() >= 2, "two ClientHellos (HRR)");
    assert!(r.c.violations.is_empty() && r.s.violations.is_empty());
}

/// QA13: post-quantum certificate chains over the QUIC TLS API. The peer's
/// Certificate message is bounded by `max_cert_list` (default 102,400 B) as
/// over TCP (A19): an SLH-DSA-SHA2-256f CA exceeds it ("excessive message
/// size", illegal_parameter alert); raised, it completes. The server's own
/// HANDSHAKE flight (what counts against NBTLS_QUIC_MAX_PENDING_OUT, QM3) is
/// the chain plus CertificateVerify and Finished. CRYPTO delivered in
/// 1,200-byte records.
#[test]
fn qa13_pq_chains_and_max_cert_list() {
    for (l, ca) in [
        ("ML-DSA-87", "ML-DSA-87"),
        ("ML-DSA-87", "SLH-DSA-SHA2-256s"),
        ("ML-DSA-87", "SLH-DSA-SHA2-256f"),
    ] {
        let chain = Arc::new(common::Chain::new(l, ca));
        let ders = chain.der_lens();
        let body = 1 + 3 + ders.iter().map(|d| 3 + d + 2).sum::<usize>();
        let srv = Cfg {
            chain: Some(chain.clone()),
            ..Default::default()
        };
        for limit in [None, Some(1usize << 20)] {
            let cli = Cfg {
                max_cert_list: limit,
                ..Default::default()
            };
            let (mut c, mut s) = pair(&cli, &srv);
            c.rcd_max = 1200;
            s.rcd_max = 1200;
            let r = run(c, s);
            let err = errors();
            let flight: usize =
                r.s.log
                    .iter()
                    .filter_map(|e| match e {
                        Ev::Send {
                            level: HANDSHAKE,
                            len,
                        } => Some(*len),
                        _ => None,
                    })
                    .sum();
            let alerts: Vec<u8> =
                r.c.log
                    .iter()
                    .filter_map(|e| match e {
                        Ev::Alert(a) => Some(*a),
                        _ => None,
                    })
                    .collect();
            println!("{}: Certificate body {body} B, limit {limit:?}: ok={} server HANDSHAKE {flight} B, client alerts {alerts:?} {err}", chain.name(), r.ok);
            if limit.is_some() || body <= 102_400 {
                assert!(r.ok, "{}: {:?} {err}", chain.name(), r.last);
                assert!(
                    flight > body && flight < (256 << 10),
                    "{}: flight {flight}",
                    chain.name()
                );
            } else {
                // the reason string does not survive (the server's drive call in
                // the same thread follows); the client's failure and its alert do.
                // 47 = illegal_parameter, what statem sends for "excessive
                // message size" (A19 shows the reason over TCP).
                assert!(!r.ok, "{}: completed over the default limit", chain.name());
                assert_eq!(
                    r.last.0 .1,
                    ffi::SSL_ERROR_SSL,
                    "{}: client {:?}",
                    chain.name(),
                    r.last
                );
                assert_eq!(alerts, [47], "{}", chain.name());
            }
        }
    }
}

/// QA11: the TLS 1.3 suite list set on the SSL is readable back in order and
/// survives SSL_set_quic_tls_cbs; the handshake honours it.
#[test]
fn qa11_suites_readable_and_kept() {
    let want = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384";
    let mut ssl = Ssl::new(&ctx(false, &Cfg::default())).unwrap();
    ssl.set_connect_state();
    let p = ssl.as_ptr();
    let cs = CString::new(want).unwrap();
    unsafe {
        assert_eq!(ffi::SSL_set_ciphersuites(p, cs.as_ptr()), 1);
        let t = table();
        let mut dummy = 0u8;
        assert_eq!(
            SSL_set_quic_tls_cbs(p, t.as_ptr(), (&mut dummy as *mut u8).cast()),
            1
        );
        let st = SSL_get_ciphers(p);
        let mut tls13 = vec![];
        for i in 0..ffi::OPENSSL_sk_num(st) {
            let c = ffi::OPENSSL_sk_value(st, i) as *const ffi::SSL_CIPHER;
            let name = cipher_name(c).unwrap();
            if name.starts_with("TLS_") {
                tls13.push((name, SSL_CIPHER_get_protocol_id(c)));
            }
        }
        println!("TLS 1.3 suites after cbs: {tls13:?}");
        let names: Vec<_> = tls13.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(names.join(":"), want);
    }
    // server prefers its own order? client lists CHACHA first, server AES-256 first
    let (c, s) = pair(
        &Cfg {
            suites: Some(want),
            ..Default::default()
        },
        &Cfg {
            suites: Some("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"),
            ..Default::default()
        },
    );
    let r = run(c, s);
    assert!(r.ok);
    println!("negotiated: {:?}", r.c.negotiated());
}

/// QA12: the role is read by SSL_set_quic_tls_cbs; it must be fixed before.
/// A client made from the generic TLS method without set_connect_state first.
#[test]
fn qa12_role_before_cbs() {
    let mut b = SslContext::builder(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    let cctx = b.build();
    for role_first in [true, false] {
        let mut ssl = Ssl::new(&cctx).unwrap();
        let p = ssl.as_ptr();
        let is_server_initially = unsafe { ffi::SSL_is_server(p) };
        if role_first {
            ssl.set_connect_state();
        }
        let mut e = Box::new(Ep {
            ssl,
            log: vec![],
            inq: Default::default(),
            rlevel: NONE,
            wlevel: NONE,
            out: vec![],
            rcd: None,
            rcd_max: usize::MAX,
            call: 0,
            peer_params: None,
            tp: (*b"client-tp").into(),
            violations: vec![],
            recv_calls: 0,
        });
        let t = table();
        let arg = (&mut *e as *mut Ep).cast();
        unsafe {
            assert_eq!(SSL_set_quic_tls_cbs(e.ssl.as_ptr(), t.as_ptr(), arg), 1);
            assert_eq!(
                SSL_set_quic_tls_transport_params(e.ssl.as_ptr(), e.tp.as_ptr(), e.tp.len()),
                1
            );
        }
        if !role_first {
            e.ssl.set_connect_state();
        }
        let s = Ep::new(true, &Cfg::default(), b"server-tp");
        let r = run(e, s);
        println!("generic method, SSL_is_server initially {is_server_initially}, role set {} cbs: ok {} last {:?} {} s.peer_params {:?}",
            if role_first { "before" } else { "after" }, r.ok, r.last, errors(), r.s.peer_params);
        if role_first {
            assert!(r.ok);
        }
    }
}
