// SPDX-License-Identifier: BSD-2-Clause
//! Executable spec of CONTRACT.md (written from the contract, not from
//! nbtls.zig) checked against the real nbtls.zig linked to a scripted OpenSSL.
//!
//! - exhaustive: every sequence of up to 3 nbtls calls × every OpenSSL outcome
//! - random: long sequences
//!
//! Per call: status = spec; OpenSSL I/O calls = 0 or 1 as the spec says (S9);
//! no I/O with a dirty error queue and queue empty on return (M6); out_n only
//! on OK and in bounds (M3, S6, S7); write chunk = min(len, 64 KiB) (S6).

use nbtls_model::*;
use std::collections::HashSet;

const CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Call {
    Handshake,
    Read(usize),
    Write(usize),
    Shutdown,
}

const CALLS: &[Call] = &[
    Call::Handshake,
    Call::Read(0),
    Call::Read(16),
    Call::Write(0),
    Call::Write(16),
    Call::Write(100_000),
    Call::Shutdown,
];

/// What OpenSSL reports for one I/O call.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Out {
    OkFull, // read: n = len; write: n = chunk
    OkOne,  // n = 1
    Shut0,
    Shut1,
    WantRead,
    WantWrite,
    ZeroReturn,
    SslEof,
    SslOther,
    Reset,
    Pipe,
    Sys0,
    Sys0Queue,
    Again,
    Intr,
    SysOther,
    Unknown,
}

const OUTS: &[Out] = &[
    Out::OkFull,
    Out::OkOne,
    Out::Shut0,
    Out::Shut1,
    Out::WantRead,
    Out::WantWrite,
    Out::ZeroReturn,
    Out::SslEof,
    Out::SslOther,
    Out::Reset,
    Out::Pipe,
    Out::Sys0,
    Out::Sys0Queue,
    Out::Again,
    Out::Intr,
    Out::SysOther,
    Out::Unknown,
];

fn kind(c: Call) -> libc::c_int {
    match c {
        Call::Handshake => K_HANDSHAKE,
        Call::Read(_) => K_READ,
        Call::Write(_) => K_WRITE,
        Call::Shutdown => K_SHUTDOWN,
    }
}

/// Outcomes that make sense for a call (OK forms differ per OpenSSL function).
fn outs_for(c: Call) -> impl Iterator<Item = Out> {
    OUTS.iter().copied().filter(move |o| match (c, o) {
        (Call::Shutdown, Out::OkFull | Out::OkOne) => false,
        (Call::Shutdown, _) => true,
        (_, Out::Shut0 | Out::Shut1) => false,
        (Call::Handshake, Out::OkOne) => false,
        _ => true,
    })
}

/// Push the scripted step for `out` on call `c`. Returns the n OpenSSL reports on success.
fn script(c: Call, out: Out) -> usize {
    let len = match c {
        Call::Read(l) => l,
        Call::Write(l) => l.min(CHUNK),
        _ => 0,
    };
    let fail_ret = match c {
        Call::Handshake | Call::Shutdown => -1,
        _ => 0,
    };
    unsafe {
        let (ret, n, e, errno_v, err, reason) = match out {
            Out::OkFull => (1, len, 0, 0, 0, 0),
            Out::OkOne => (1, 1, 0, 0, 0, 0),
            Out::Shut0 => (0, 0, 0, 0, 0, 0),
            Out::Shut1 => (1, 0, 0, 0, 0, 0),
            Out::WantRead => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_WANT_READ, 0, 0, 0),
            Out::WantWrite => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_WANT_WRITE, 0, 0, 0),
            Out::ZeroReturn => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_ZERO_RETURN, 0, 0, 0),
            Out::SslEof => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SSL,
                0,
                0x1001,
                NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING,
            ),
            Out::SslOther => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_SSL, 0, 0x1002, 999),
            Out::Reset => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SYSCALL,
                NBTLS_SYS_ECONNRESET,
                0,
                0,
            ),
            Out::Pipe => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SYSCALL,
                NBTLS_SYS_EPIPE,
                0,
                0,
            ),
            Out::Sys0 => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_SYSCALL, 0, 0, 0),
            Out::Sys0Queue => (fail_ret, 0, NBTLS_SYS_SSL_ERROR_SYSCALL, 0, 0x1003, 1),
            Out::Again => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SYSCALL,
                NBTLS_SYS_EAGAIN,
                0,
                0,
            ),
            Out::Intr => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SYSCALL,
                NBTLS_SYS_EINTR,
                0,
                0,
            ),
            Out::SysOther => (
                fail_ret,
                0,
                NBTLS_SYS_SSL_ERROR_SYSCALL,
                5, /* EIO */
                0,
                0,
            ),
            Out::Unknown => (fail_ret, 0, 4242, 0, 0, 0),
        };
        nbtls_model_push(kind(c), ret, n, e, errno_v, err, reason);
        n
    }
}

// ------------------------------------------------------------------ the spec

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Handshaking,
    Established,
    Failed,
}

#[derive(Clone, Debug)]
struct Spec {
    phase: Phase,
    read_end: Option<i32>,
    write_end: Option<i32>,
    write_pending: Option<usize>,
    shutdown_started: bool,
    /// S8: final shutdown status (OK or TRUNCATED), sticky
    shutdown_done: Option<i32>,
}

enum Dir {
    Read,
    Write,
}

/// E1, verbatim from CONTRACT.md.
fn e1(out: Out, dir: Dir) -> i32 {
    match out {
        Out::WantRead => NBTLS_WANT_READ,
        Out::WantWrite => NBTLS_WANT_WRITE,
        Out::ZeroReturn => NBTLS_EOF,
        Out::SslEof => NBTLS_TRUNCATED,
        Out::Reset | Out::Pipe => NBTLS_TRUNCATED,
        Out::Sys0 => NBTLS_TRUNCATED,
        Out::Again | Out::Intr => match dir {
            Dir::Read => NBTLS_WANT_READ,
            Dir::Write => NBTLS_WANT_WRITE,
        },
        Out::SslOther | Out::Sys0Queue | Out::SysOther | Out::Unknown => NBTLS_ERROR,
        Out::OkFull | Out::OkOne | Out::Shut0 | Out::Shut1 => unreachable!(),
    }
}

/// Spec's answer to one call: Ok((status, n_on_ok)) if I/O happens with `out`,
/// or the no-I/O status. `None` from `needs_io` means no I/O.
impl Spec {
    fn new() -> Spec {
        Spec {
            phase: Phase::Handshaking,
            read_end: None,
            write_end: None,
            write_pending: None,
            shutdown_started: false,
            shutdown_done: None,
        }
    }

    /// Status if the call performs no I/O (else None).
    fn no_io(&self, c: Call) -> Option<i32> {
        match c {
            Call::Handshake => match self.phase {
                Phase::Established => Some(NBTLS_OK),
                Phase::Failed => Some(NBTLS_ERROR),
                Phase::Handshaking => None,
            },
            Call::Read(len) => {
                if self.phase == Phase::Failed {
                    Some(NBTLS_ERROR) // S3
                } else if self.phase != Phase::Established {
                    Some(NBTLS_MISUSE) // S2
                } else if let Some(st) = self.read_end {
                    Some(st) // S4
                } else if len == 0 {
                    Some(NBTLS_OK) // S7
                } else {
                    None
                }
            }
            Call::Write(len) => {
                if self.phase == Phase::Failed {
                    Some(NBTLS_ERROR)
                } else if self.phase != Phase::Established || self.shutdown_started {
                    Some(NBTLS_MISUSE) // S2, S8
                } else if let Some(st) = self.write_end {
                    Some(st)
                } else if self.write_pending.is_some_and(|p| p != len) {
                    Some(NBTLS_MISUSE) // O3
                } else if len == 0 {
                    Some(NBTLS_OK) // S6
                } else {
                    None
                }
            }
            Call::Shutdown => {
                if self.phase == Phase::Failed {
                    Some(NBTLS_ERROR)
                } else if self.phase != Phase::Established {
                    Some(NBTLS_MISUSE)
                } else if let Some(st) = self.shutdown_done {
                    Some(st) // S8: the same final status, no I/O
                } else if self.peer_gone() {
                    Some(NBTLS_TRUNCATED) // S8: nobody to tell, no I/O
                } else if self.write_pending.is_some() {
                    Some(NBTLS_MISUSE) // S8 / A6b
                } else {
                    None
                }
            }
        }
    }

    fn peer_gone(&self) -> bool {
        self.read_end == Some(NBTLS_TRUNCATED) || self.write_end == Some(NBTLS_TRUNCATED)
    }

    /// State changes of a call that performs no I/O (call when `no_io` is Some).
    fn no_io_effect(&mut self, c: Call) {
        if let Call::Shutdown = c {
            if self.phase == Phase::Established && self.shutdown_done.is_none() && self.peer_gone()
            {
                self.shutdown_started = true; // S8: later writes are MISUSE
                self.shutdown_done = Some(NBTLS_TRUNCATED);
            }
        }
    }

    /// Apply an I/O outcome; returns the status nbtls must report.
    fn with_io(&mut self, c: Call, out: Out) -> i32 {
        let st = match c {
            Call::Handshake => match out {
                Out::OkFull => {
                    self.phase = Phase::Established;
                    NBTLS_OK
                }
                o => {
                    let st = e1(o, Dir::Read);
                    if st != NBTLS_WANT_READ && st != NBTLS_WANT_WRITE {
                        self.phase = Phase::Failed; // S1
                    }
                    st
                }
            },
            Call::Read(_) => match out {
                Out::OkFull | Out::OkOne => NBTLS_OK,
                o => {
                    let st = e1(o, Dir::Read);
                    if st == NBTLS_EOF || st == NBTLS_TRUNCATED {
                        self.read_end = Some(st);
                    }
                    st
                }
            },
            Call::Write(len) => match out {
                Out::OkFull | Out::OkOne => {
                    self.write_pending = None;
                    NBTLS_OK
                }
                o => {
                    let st = e1(o, Dir::Write);
                    if st == NBTLS_WANT_READ || st == NBTLS_WANT_WRITE {
                        self.write_pending = Some(len);
                    } else {
                        self.write_pending = None;
                        if st == NBTLS_TRUNCATED || st == NBTLS_EOF {
                            self.write_end = Some(NBTLS_TRUNCATED);
                        }
                    }
                    st
                }
            },
            Call::Shutdown => {
                self.shutdown_started = true;
                match out {
                    Out::Shut0 | Out::Shut1 | Out::WantRead => {
                        self.shutdown_done = Some(NBTLS_OK); // S8 / A10
                        NBTLS_OK
                    }
                    o => {
                        let st = e1(o, Dir::Write);
                        if st == NBTLS_TRUNCATED || st == NBTLS_EOF {
                            self.shutdown_done = Some(NBTLS_TRUNCATED);
                            self.write_end = Some(NBTLS_TRUNCATED);
                            NBTLS_TRUNCATED
                        } else {
                            st
                        }
                    }
                }
            }
        };
        if st == NBTLS_ERROR {
            self.phase = Phase::Failed; // S3
        }
        st
    }
}

// ------------------------------------------------------------------ runner

struct Session(*mut nbtls_session);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { nbtls_free(self.0) };
    }
}

fn open() -> Session {
    unsafe {
        nbtls_model_reset();
        let s = nbtls_new(0x1000 as *mut libc::c_void, 3, NBTLS_ROLE_SERVER, 0);
        assert!(!s.is_null());
        assert_eq!(nbtls_model_refs(), 1, "M1: own reference");
        assert_eq!(nbtls_model_prepared(), 1);
        Session(s)
    }
}

/// One call against nbtls and the spec, with all per-call checks.
/// `leftover`: errors the caller left on the queue before the call (M6).
fn step(z: &Session, spec: &mut Spec, c: Call, out: Option<Out>, leftover: bool, trace: &str) {
    let ctx = || format!("{trace} → {c:?} {out:?}");
    let expect_io = spec.no_io(c).is_none();
    let mut n_ok = 0usize;
    if expect_io {
        n_ok = script(c, out.expect("I/O expected: need an outcome"));
    }
    let before = unsafe { nbtls_model_calls(kind(c)) };
    if leftover {
        unsafe { nbtls_model_set_errq(0xBAD) };
    }
    let mut out_n = usize::MAX;
    let mut buf = [0u8; 16];
    let data = vec![0u8; 100_000];
    let st = unsafe {
        match c {
            Call::Handshake => nbtls_handshake(z.0),
            Call::Read(len) => nbtls_read(z.0, buf.as_mut_ptr(), len, &mut out_n),
            Call::Write(len) => nbtls_write(z.0, data.as_ptr(), len, &mut out_n),
            Call::Shutdown => nbtls_shutdown(z.0),
        }
    };
    let want = match spec.no_io(c) {
        Some(s) => {
            spec.no_io_effect(c);
            s
        }
        None => spec.with_io(c, out.unwrap()),
    };
    unsafe {
        assert_eq!(st, want, "status: {}", ctx());
        assert_eq!(
            nbtls_model_calls(kind(c)) - before,
            expect_io as usize,
            "S9: I/O count: {}",
            ctx()
        );
        assert_eq!(nbtls_model_unexpected(), 0, "unscripted I/O: {}", ctx());
        assert_eq!(
            nbtls_model_pending(kind(c)),
            0,
            "scripted I/O not consumed: {}",
            ctx()
        );
        assert_eq!(
            nbtls_model_dirty_io(),
            0,
            "M6: I/O with a dirty error queue: {}",
            ctx()
        );
        assert_eq!(
            nbtls_model_errq(),
            0,
            "M6: error queue not empty on return: {}",
            ctx()
        );
        assert_eq!(
            nbtls_model_oversize(),
            0,
            "model: scripted n > buffer: {}",
            ctx()
        );
        if let Call::Write(len) = c {
            if expect_io {
                assert_eq!(
                    nbtls_model_last_write_len(),
                    len.min(CHUNK),
                    "S6: chunk: {}",
                    ctx()
                );
            }
        }
        match c {
            Call::Read(_) | Call::Write(_) => {
                if st == NBTLS_OK {
                    let expect_n = if expect_io { n_ok } else { 0 };
                    assert_eq!(out_n, expect_n, "M3/S6/S7: out_n: {}", ctx());
                } else {
                    assert_eq!(out_n, usize::MAX, "M3: out_n written on {st}: {}", ctx());
                }
            }
            _ => {}
        }
    }
}

/// Every sequence of `depth` calls with every applicable outcome.
fn explore(depth: usize, prefix: &mut Vec<(Call, Option<Out>)>, count: &mut u64, leftover: bool) {
    // replay prefix on a fresh session, then try each extension
    for &c in CALLS {
        // the outcome only matters if the spec says the call does I/O
        let mut spec = Spec::new();
        for &(pc, po) in prefix.iter() {
            match spec.no_io(pc) {
                Some(_) => spec.no_io_effect(pc),
                None => {
                    spec.with_io(pc, po.unwrap());
                }
            }
        }
        let outs: Vec<Option<Out>> = if spec.no_io(c).is_some() {
            vec![None]
        } else {
            outs_for(c).map(Some).collect()
        };
        for out in outs {
            let z = open();
            let mut spec = Spec::new();
            let mut trace = String::new();
            for &(pc, po) in prefix.iter() {
                step(&z, &mut spec, pc, po, leftover, &trace);
                trace.push_str(&format!("{pc:?}/{po:?} "));
            }
            step(&z, &mut spec, c, out, leftover, &trace);
            drop(z);
            assert_eq!(
                unsafe { nbtls_model_refs() },
                0,
                "M1/M5: reference not released"
            );
            *count += 1;
            if prefix.len() + 1 < depth {
                prefix.push((c, out));
                explore(depth, prefix, count, leftover);
                prefix.pop();
            }
        }
    }
}

#[test]
fn exhaustive_depth3() {
    for leftover in [false, true] {
        let mut count = 0;
        explore(3, &mut Vec::new(), &mut count, leftover);
        eprintln!("exhaustive depth 3 (leftover errors: {leftover}): {count} sequences");
        assert!(count > 5_000, "enumeration shrank: {count}");
    }
}

/// Long random sequences, biased to get past the handshake.
#[test]
fn random_depth8() {
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let mut rnd = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let mut seen = HashSet::new();
    for _ in 0..200_000 {
        let z = open();
        let mut spec = Spec::new();
        let mut trace = String::new();
        // usually start with a successful handshake
        if rnd(4) != 0 {
            step(&z, &mut spec, Call::Handshake, Some(Out::OkFull), false, "");
            trace.push_str("Handshake/OkFull ");
        }
        for _ in 0..8 {
            let c = CALLS[rnd(CALLS.len())];
            let out = if spec.no_io(c).is_some() {
                None
            } else {
                let opts: Vec<Out> = outs_for(c).collect();
                // favour progress-ish outcomes so states get deep
                Some(if rnd(3) == 0 {
                    opts[rnd(opts.len())]
                } else {
                    opts[rnd(opts.len().min(6))]
                })
            };
            step(&z, &mut spec, c, out, rnd(2) == 0, &trace);
            trace.push_str(&format!("{c:?}/{out:?} "));
            seen.insert(format!(
                "{:?}|{:?}|{:?}|{}|{:?}",
                spec.phase,
                spec.read_end,
                spec.write_pending.is_some(),
                spec.shutdown_started,
                spec.shutdown_done
            ));
        }
        drop(z);
        assert_eq!(unsafe { nbtls_model_refs() }, 0);
    }
    eprintln!("random: {} distinct spec states reached", seen.len());
}

// ------------------------------------------------------------------ nbtls_new (M1)

#[test]
fn m1_new_failure_paths_change_nothing() {
    unsafe {
        let ssl = 0x1000 as *mut libc::c_void;
        let cases: [(&str, fn()); 4] = [
            ("has bio", || nbtls_model_set_has_bio(1)),
            ("fd invalid", || nbtls_model_set_fd_valid(0)),
            ("up_ref fails", || nbtls_model_set_up_ref_ret(0)),
            ("set_fd fails", || nbtls_model_set_set_fd_ret(0)),
        ];
        for (name, setup) in cases {
            nbtls_model_reset();
            setup();
            let had_bio = name == "has bio";
            assert!(
                nbtls_new(ssl, 3, NBTLS_ROLE_SERVER, 0).is_null(),
                "{name}: accepted"
            );
            assert_eq!(nbtls_model_refs(), 0, "{name}: reference kept");
            assert_eq!(nbtls_model_prepared(), 0, "{name}: SSL configured");
            assert_eq!(nbtls_model_errq(), 0, "{name}: M6");
            let _ = had_bio;
        }
        nbtls_model_reset();
        assert!(
            nbtls_new(std::ptr::null_mut(), 3, NBTLS_ROLE_SERVER, 0).is_null(),
            "null ssl"
        );
        assert!(
            nbtls_new(ssl, -1, NBTLS_ROLE_SERVER, 0).is_null(),
            "negative fd"
        );
        assert!(nbtls_new(ssl, 3, 7, 0).is_null(), "bad role");
        assert!(
            nbtls_new(ssl, 3, NBTLS_ROLE_CLIENT, 0x80).is_null(),
            "unknown flag"
        );
        assert_eq!(nbtls_model_refs(), 0);
        assert_eq!(nbtls_model_prepared(), 0);
        let s = nbtls_new(ssl, 3, NBTLS_ROLE_CLIENT, NBTLS_F_KTLS);
        assert!(!s.is_null());
        nbtls_free(s);
        assert_eq!(nbtls_model_refs(), 0);
    }
}

/// E3: last_error / last_errno after a failure; NUL-terminated and bounded.
#[test]
fn e3_last_error() {
    let z = open();
    let mut spec = Spec::new();
    step(&z, &mut spec, Call::Handshake, Some(Out::OkFull), false, "");
    step(&z, &mut spec, Call::Read(16), Some(Out::Reset), false, "");
    unsafe {
        assert_eq!(nbtls_last_errno(z.0), NBTLS_SYS_ECONNRESET);
        let mut b = [0xEEu8; 8];
        // M7: returns bytes written before the NUL, < len
        assert_eq!(nbtls_last_error(z.0, b.as_mut_ptr().cast(), 4), 3);
        assert_eq!(b[3], 0);
        assert!(b[4..].iter().all(|&x| x == 0xEE));
        assert_eq!(nbtls_last_error(z.0, b.as_mut_ptr().cast(), 0), 0);
        let mut full = [0xEEu8; NBTLS_ERROR_MAX as usize];
        let n = nbtls_last_error(z.0, full.as_mut_ptr().cast(), full.len());
        assert!(
            n > 0 && n < full.len() && full[n] == 0 && !full[..n].contains(&0),
            "n={n}"
        );
    }
}

// ------------------------------------------------------------------ KTLS modes (K1, K6)

/// nbtls_new configures exactly what each KTLS mode says, and refuses both at once.
#[test]
fn k1_k6_ktls_mode_configuration() {
    unsafe {
        let ssl = 0x1000 as *mut libc::c_void;
        // (flags, accepted, KTLS option, NO_RENEGOTIATION, msg callback)
        for (flags, ok, ktls, noreneg, cb) in [
            (0, true, 0, 0, 0),
            (NBTLS_F_KTLS, true, 1, 1, 0),
            (NBTLS_F_KTLS_TLS12, true, 1, 1, 1),
            (NBTLS_F_KTLS | NBTLS_F_KTLS_TLS12, false, 0, 0, 0),
            (0x4, false, 0, 0, 0),
        ] {
            nbtls_model_reset();
            let s = nbtls_new(ssl, 3, NBTLS_ROLE_SERVER, flags);
            assert_eq!(!s.is_null(), ok, "flags {flags:#x}: accepted");
            assert_eq!(
                nbtls_model_opt_ktls(),
                ktls,
                "flags {flags:#x}: SSL_OP_ENABLE_KTLS"
            );
            assert_eq!(
                nbtls_model_opt_no_reneg(),
                noreneg,
                "flags {flags:#x}: SSL_OP_NO_RENEGOTIATION"
            );
            assert_eq!(
                nbtls_model_has_msg_cb(),
                cb,
                "flags {flags:#x}: msg callback"
            );
            if !ok {
                assert_eq!(
                    nbtls_model_refs(),
                    0,
                    "flags {flags:#x}: M1 failure changed something"
                );
                assert_eq!(nbtls_model_prepared(), 0);
            }
            nbtls_free(s);
        }
    }
}

/// W1/W3: the spill wbio is installed when the handshake completes, iff the
/// session is TLS 1.3 without KTLS TX; with it a write hands at most 16 KiB to
/// one SSL_write_ex; nbtls_free of a session with an empty spill restores the
/// socket wbio.
#[test]
fn w1_spill_wbio() {
    unsafe {
        for tls13 in [0, 1] {
            for tx in [0, 1] {
                let z = open();
                nbtls_model_set_tls13(tls13);
                nbtls_model_set_ktls(tx, 0);
                nbtls_model_push(K_HANDSHAKE, 1, 0, 0, 0, 0, 0);
                assert_eq!(nbtls_handshake(z.0), NBTLS_OK);
                let spill = tls13 == 1 && tx == 0;
                assert_eq!(
                    nbtls_model_wbio_installs(),
                    spill as usize,
                    "tls13={tls13} tx={tx}"
                );
                assert_eq!(nbtls_model_wbio_attached(), spill as libc::c_int);
                let buf = vec![0u8; 100_000];
                let mut n = 0usize;
                nbtls_model_push(K_WRITE, 1, 100_000, 0, 0, 0, 0);
                assert_eq!(nbtls_write(z.0, buf.as_ptr(), buf.len(), &mut n), NBTLS_OK);
                let chunk = if spill { 16384 } else { CHUNK };
                assert_eq!(nbtls_model_last_write_len(), chunk, "tls13={tls13} tx={tx}");
                assert_eq!(n, chunk);
                drop(z);
                assert_eq!(
                    nbtls_model_wbio_attached(),
                    0,
                    "W3: spill freed with the session"
                );
                assert_eq!(nbtls_model_unexpected(), 0);
            }
        }
    }
}

/// K6: the gate clears KTLS iff it sees a handshake ServerHello of a TLS 1.3
/// session — in both directions (server sends it, client receives it).
#[test]
fn k6_gate_decision_table() {
    const HANDSHAKE: libc::c_int = 22;
    const ALERT: libc::c_int = 21;
    const SERVER_HELLO: u8 = 2;
    const CLIENT_HELLO: u8 = 1;
    const FINISHED: u8 = 20;
    unsafe {
        for tls13 in [0, 1] {
            for (ct, first) in [
                (HANDSHAKE, SERVER_HELLO),
                (HANDSHAKE, CLIENT_HELLO),
                (HANDSHAKE, FINISHED),
                (ALERT, SERVER_HELLO),
            ] {
                for write_p in [0, 1] {
                    for role in [NBTLS_ROLE_SERVER, NBTLS_ROLE_CLIENT] {
                        nbtls_model_reset();
                        let s = nbtls_new(0x1000 as *mut libc::c_void, 3, role, NBTLS_F_KTLS_TLS12);
                        assert!(!s.is_null());
                        nbtls_model_set_tls13(tls13);
                        nbtls_model_deliver(ct, first, write_p);
                        let cleared = nbtls_model_opt_ktls() == 0;
                        let expect = tls13 == 1 && ct == HANDSHAKE && first == SERVER_HELLO;
                        assert_eq!(
                            cleared, expect,
                            "tls13={tls13} ct={ct} type={first} write_p={write_p} role={role}"
                        );
                        assert_eq!(nbtls_model_errq(), 0);
                        nbtls_free(s);
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ O2: overlapping calls

thread_local! {
    static REENTER_ON: std::cell::Cell<*mut nbtls_session> = const { std::cell::Cell::new(std::ptr::null_mut()) };
    static REENTER_SAW: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Runs inside OpenSSL I/O of an nbtls call: every nbtls function on the same
/// session must refuse without touching anything.
extern "C" fn reenter_all() {
    let s = REENTER_ON.with(|c| c.get());
    let mut b = [0xEEu8; 16];
    let mut n = usize::MAX;
    let saw = unsafe {
        let mut v = vec![
            format!("handshake {}", nbtls_handshake(s)),
            format!("read {}", nbtls_read(s, b.as_mut_ptr(), 4, &mut n)),
            format!("write {}", nbtls_write(s, b.as_ptr(), 4, &mut n)),
            format!("shutdown {}", nbtls_shutdown(s)),
            format!("ktls {}", nbtls_ktls(s)),
        ];
        let len = nbtls_last_error(s, b.as_mut_ptr().cast(), b.len());
        v.push(format!("last_error {len} {:#x}", b[0]));
        v.push(format!("last_errno {}", nbtls_last_errno(s)));
        v.push(format!("out_n untouched {}", n == usize::MAX));
        v
    };
    REENTER_SAW.with(|r| *r.borrow_mut() = saw);
}

/// O2: a call that overlaps another call on the same session (a second thread,
/// simulated deterministically by re-entering from inside OpenSSL I/O) is
/// refused: MISUSE from I/O functions, 0 / "" from introspection, no I/O, no
/// state change; the outer call then completes exactly as the spec says.
#[test]
fn o2_overlapping_calls_are_refused() {
    let want = vec![
        format!("handshake {NBTLS_MISUSE}"),
        format!("read {NBTLS_MISUSE}"),
        format!("write {NBTLS_MISUSE}"),
        format!("shutdown {NBTLS_MISUSE}"),
        "ktls 0".to_string(),
        "last_error 0 0x0".to_string(),
        "last_errno 0".to_string(),
        "out_n untouched true".to_string(),
    ];
    // (setup calls, the outer call that gets overlapped, its outcome)
    type Case = (Vec<(Call, Out)>, Call, Out);
    let cases: Vec<Case> = vec![
        (vec![], Call::Handshake, Out::OkFull),
        (
            vec![
                (Call::Handshake, Out::OkFull),
                (Call::Write(16), Out::Reset),
            ],
            Call::Read(16),
            Out::OkFull,
        ), // an error is stored
        (
            vec![(Call::Handshake, Out::OkFull)],
            Call::Write(16),
            Out::OkFull,
        ),
        (
            vec![(Call::Handshake, Out::OkFull)],
            Call::Shutdown,
            Out::Shut1,
        ),
    ];
    for (setup, outer, out) in cases {
        let z = open();
        unsafe { nbtls_model_set_ktls(1, 1) }; // so "ktls 0" means refused, not "no KTLS"
        let mut spec = Spec::new();
        for (c, o) in &setup {
            step(&z, &mut spec, *c, Some(*o), false, "setup");
        }
        REENTER_ON.with(|c| c.set(z.0));
        REENTER_SAW.with(|r| r.borrow_mut().clear());
        unsafe { nbtls_model_set_reenter(Some(reenter_all)) };
        step(
            &z,
            &mut spec,
            outer,
            Some(out),
            false,
            &format!("{setup:?} then overlapped"),
        );
        let saw = REENTER_SAW.with(|r| r.borrow().clone());
        assert_eq!(saw, want, "O2: calls overlapping {outer:?}");
        // and the session is still usable afterwards, per the spec
        if spec.no_io(Call::Read(0)).is_some() {
            step(&z, &mut spec, Call::Read(0), None, false, "after overlap");
        }
    }
}

extern "C" fn reenter_free() {
    let s = REENTER_ON.with(|c| c.get());
    unsafe { nbtls_free(s) };
}

/// Child of o2_free_in_use_aborts: frees the session from inside a call on it.
#[test]
#[ignore = "aborts by design; run by o2_free_in_use_aborts"]
fn o2_free_in_use_child() {
    let z = open();
    let mut spec = Spec::new();
    REENTER_ON.with(|c| c.set(z.0));
    unsafe { nbtls_model_set_reenter(Some(reenter_free)) };
    step(&z, &mut spec, Call::Handshake, Some(Out::OkFull), false, "");
    std::mem::forget(z);
}

/// O2: nbtls_free on a session that is in use would be a use-after-free in the
/// other call; nbtls aborts with a message instead.
#[test]
fn o2_free_in_use_aborts() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "o2_free_in_use_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    // the abort is expected: no core file
    unsafe {
        cmd.pre_exec(|| {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &none);
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGABRT),
        "status {:?}, stderr: {err}",
        out.status
    );
    assert!(
        err.contains("nbtls: panic: nbtls_free on a session in use"),
        "stderr: {err}"
    );
}

// ------------------------------------------------------------------ W2: spill classes and limits

/// CONTRACT W2c, from the contract's numbers
const W2_ORDINARY: usize = 16_645 + 16_384;
const W2_ANSWER: usize = 16_865_496;
/// any state that is not an answer state (the double's "OK")
const ST_OTHER: libc::c_int = 1;

/// A TLS 1.3 session after its handshake: the spill wbio is installed.
fn spill_session() -> Session {
    unsafe {
        let z = open();
        nbtls_model_set_tls13(1);
        nbtls_model_push(K_HANDSHAKE, 1, 0, 0, 0, 0, 0);
        assert_eq!(nbtls_handshake(z.0), NBTLS_OK);
        assert_eq!(nbtls_model_wbio_attached(), 1);
        z
    }
}

fn wr(len: usize, st: libc::c_int) -> libc::c_int {
    unsafe { nbtls_model_wbio_write(len, st) }
}

fn refused(r: libc::c_int, what: &str) {
    assert_eq!(r, 0, "{what}: taken");
    assert_eq!(
        unsafe { nbtls_sys_errno_get() },
        unsafe { NBTLS_SYS_ENOBUFS },
        "{what}: errno"
    );
}

fn states() -> (libc::c_int, libc::c_int, libc::c_int, libc::c_int) {
    unsafe {
        (
            NBTLS_SYS_TLS_ST_CW_CERT,
            NBTLS_SYS_TLS_ST_CW_COMP_CERT,
            NBTLS_SYS_TLS_ST_CW_CERT_VRFY,
            NBTLS_SYS_TLS_ST_CW_FINISHED,
        )
    }
}

/// W2c ordinary: at most 32,029 B held; what the socket takes does not count.
#[test]
fn w2_ordinary_limit() {
    unsafe {
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        assert_eq!(wr(W2_ORDINARY, ST_OTHER), 1);
        refused(wr(1, ST_OTHER), "one byte over");
        drop(z);
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        refused(wr(W2_ORDINARY + 1, ST_OTHER), "one write over");
        drop(z);
        let _z = spill_session();
        nbtls_model_set_fd_room(100);
        assert_eq!(
            wr(W2_ORDINARY + 100, ST_OTHER),
            1,
            "100 B went to the socket"
        );
        assert_eq!(nbtls_model_fd_out(), 100);
        assert_eq!(nbtls_model_fd_mismatch(), 0);
    }
}

/// W2c answer: at most 16,865,496 B held, separately from ordinary bytes;
/// every answer state counts (COMP_CERT too).
#[test]
fn w2_answer_limit() {
    let (cert, comp, cv, fin) = states();
    unsafe {
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        assert_eq!(wr(W2_ANSWER, cert), 1);
        refused(wr(1, fin), "answer one byte over");
        drop(z);
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        refused(wr(W2_ANSWER + 1, comp), "compressed certificate over");
        drop(z);
        let _z = spill_session();
        nbtls_model_set_fd_room(0);
        assert_eq!(wr(W2_ORDINARY, ST_OTHER), 1);
        assert_eq!(wr(W2_ANSWER - 1000, cert), 1, "separate limits");
        assert_eq!(wr(900, cv), 1);
        assert_eq!(wr(100, fin), 1);
        refused(wr(1, ST_OTHER), "ordinary still at its limit");
    }
}

/// W2c one answer at a time: a new answer (CW_CERT / CW_COMP_CERT after
/// CW_FINISHED) is refused while bytes of the previous one are held; once
/// they are out, it is taken. The answer's own writes come back to back:
/// answer bytes after ordinary ones while the answer is held are refused.
#[test]
fn w2_one_answer_at_a_time() {
    let (cert, comp, cv, fin) = states();
    unsafe {
        // the ML-DSA-87 answer (A20) behind an application record, socket full
        let flight = |c| {
            assert_eq!(wr(14_788, c), 1);
            assert_eq!(wr(4_657, cv), 1);
            assert_eq!(wr(74, fin), 1);
        };
        for first in [cert, comp] {
            for second in [cert, comp] {
                for ku_between in [false, true] {
                    let _z = spill_session();
                    nbtls_model_set_fd_room(0);
                    assert_eq!(wr(16_406, ST_OTHER), 1);
                    flight(first);
                    if ku_between {
                        assert_eq!(wr(27, ST_OTHER), 1, "KeyUpdate answer meanwhile");
                    }
                    refused(wr(100, second), "second answer while the first is held");
                }
            }
        }
        // drained completely: the next answer is taken
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        flight(cert);
        nbtls_model_set_fd_room(usize::MAX);
        assert_eq!(wr(1, ST_OTHER), 1, "flushes the held bytes first");
        nbtls_model_set_fd_room(0);
        flight(cert);
        // drained in part (ordinary bytes before it and some of the answer): still refused
        drop(z);
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        assert_eq!(wr(16_406, ST_OTHER), 1);
        flight(cert);
        nbtls_model_set_fd_room(16_406 + 10_000);
        assert_eq!(wr(1, ST_OTHER), 1);
        nbtls_model_set_fd_room(0);
        refused(wr(100, cert), "answer partly held");
        // only the last byte of the answer left
        drop(z);
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        flight(cert);
        nbtls_model_set_fd_room(14_788 + 4_657 + 73);
        assert_eq!(wr(1, ST_OTHER), 1);
        nbtls_model_set_fd_room(0);
        refused(wr(100, cert), "one answer byte held");
        // one Certificate in several writes is one answer
        drop(z);
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        for _ in 0..4 {
            assert_eq!(wr(5_000, cert), 1);
        }
        assert_eq!(wr(4_657, cv), 1);
        assert_eq!(wr(74, fin), 1);
        // not back to back
        drop(z);
        let _z = spill_session();
        nbtls_model_set_fd_room(0);
        assert_eq!(wr(5_000, cert), 1);
        assert_eq!(wr(27, ST_OTHER), 1);
        refused(wr(4_657, cv), "answer bytes after ordinary ones while held");
        assert_eq!(nbtls_model_fd_mismatch(), 0);
    }
}

extern "C" fn answer_inside_read() {
    let (cert, _, cv, fin) = states();
    assert_eq!(wr(14_788, cert), 1);
    assert_eq!(wr(4_657, cv), 1);
    assert_eq!(wr(74, fin), 1);
}

/// W1 / S11: an `nbtls_read` whose SSL_read leaves bytes in the spill (here
/// the answer to a post-handshake CertificateRequest, written inside it, A17)
/// returns NBTLS_WANT_EITHER while the socket refuses them: the peer may
/// wait for the answer and send nothing, or send and read nothing until we have
/// read; a caller waiting for one direction would wait forever. Once they are out, WANT_READ again.
#[test]
fn w1_read_with_held_bytes_wants_either() {
    let want_read = || unsafe {
        nbtls_model_push(K_READ, 0, 0, NBTLS_SYS_SSL_ERROR_WANT_READ, 0, 0, 0);
    };
    let read = |z: &Session| {
        let mut b = [0u8; 16];
        let mut n = 0usize;
        unsafe { nbtls_read(z.0, b.as_mut_ptr(), b.len(), &mut n) }
    };
    unsafe {
        // the answer is written inside SSL_read, socket full
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        nbtls_model_set_reenter(Some(answer_inside_read));
        want_read();
        assert_eq!(read(&z), NBTLS_WANT_EITHER, "answer held");
        // still full: the retry tries again (one write(2), EAGAIN)
        want_read();
        let out = nbtls_model_fd_out();
        assert_eq!(read(&z), NBTLS_WANT_EITHER, "still held");
        assert_eq!(nbtls_model_fd_out(), out);
        // part of it goes out, the rest is still refused
        nbtls_model_set_fd_room(10_000);
        want_read();
        assert_eq!(read(&z), NBTLS_WANT_EITHER, "partly out");
        // all of it goes out
        nbtls_model_set_fd_room(usize::MAX);
        want_read();
        assert_eq!(read(&z), NBTLS_WANT_READ, "answer out");
        assert_eq!(nbtls_model_fd_out(), 14_788 + 4_657 + 74);
        assert_eq!(nbtls_model_fd_mismatch(), 0);
        drop(z);
        // held bytes that leave while SSL_read runs: WANT_READ
        let z = spill_session();
        nbtls_model_set_fd_room(0);
        answer_inside_read();
        nbtls_model_set_fd_room(usize::MAX);
        want_read();
        assert_eq!(read(&z), NBTLS_WANT_READ, "flushed first");
        drop(z);
        // data comes first: OK, the held bytes do not change it
        let _z = spill_session();
        nbtls_model_set_fd_room(0);
        nbtls_model_set_reenter(Some(answer_inside_read));
        nbtls_model_push(K_READ, 1, 5, 0, 0, 0, 0);
        assert_eq!(read(&_z), NBTLS_OK);
        assert_eq!(nbtls_model_unexpected(), 0);
    }
}

/// W2a: the FIFO keeps every byte, in order, exactly once, across chunk
/// boundaries and partial socket writes (lengths around 16 KiB).
#[test]
fn w2_fifo_keeps_order() {
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut rnd = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    unsafe {
        for round in 0..200 {
            let _z = spill_session();
            let mut refusal = false;
            for _ in 0..50 {
                let room = match rnd(4) {
                    0 => 0,
                    1 => rnd(70_000) as usize,
                    2 => [16_383, 16_384, 16_385, 1][rnd(4) as usize],
                    _ => usize::MAX,
                };
                nbtls_model_set_fd_room(room);
                let len = match rnd(3) {
                    0 => 1 + rnd(40) as usize,
                    1 => [16_383, 16_384, 16_385, 32_768][rnd(4) as usize],
                    _ => 1 + rnd(20_000) as usize,
                };
                let r = wr(len, ST_OTHER);
                if r == 0 {
                    refused(r, "over the ordinary limit");
                    refusal = true;
                    break; // the session would be FAILED; start a new one
                }
                assert_eq!(nbtls_model_fd_mismatch(), 0, "round {round}");
            }
            if !refusal {
                nbtls_model_set_fd_room(usize::MAX);
                assert_eq!(wr(1, ST_OTHER), 1);
                assert_eq!(
                    nbtls_model_fd_out(),
                    nbtls_model_wbio_fed(),
                    "round {round}: everything out once"
                );
            }
            assert_eq!(nbtls_model_fd_mismatch(), 0, "round {round}");
        }
    }
}

// ------------------------------------------------------------------ G1/G2: negotiated group

fn gname(id: u16) -> Option<String> {
    let p = unsafe { nbtls_group_name(id) };
    (!p.is_null()).then(|| {
        unsafe { std::ffi::CStr::from_ptr(p) }
            .to_str()
            .unwrap()
            .to_owned()
    })
}

/// G1 from what SSL_get_negotiated_group reports (A22): TLSEXT_nid_unknown |
/// codepoint → the codepoint; every NID OpenSSL uses for a TLS group → its
/// IANA codepoint (table from the IANA registry, written from the contract);
/// nothing / an unknown NID → 0. G2 names every codepoint listed. No I/O.
#[test]
fn g1_g2_group_mapping() {
    unsafe {
        let nids: [(libc::c_int, u16, &str); 16] = [
            (NBTLS_SYS_NID_X9_62_prime256v1, 23, "secp256r1"),
            (NBTLS_SYS_NID_secp384r1, 24, "secp384r1"),
            (NBTLS_SYS_NID_secp521r1, 25, "secp521r1"),
            (NBTLS_SYS_NID_brainpoolP256r1, 26, "brainpoolP256r1"),
            (NBTLS_SYS_NID_brainpoolP384r1, 27, "brainpoolP384r1"),
            (NBTLS_SYS_NID_brainpoolP512r1, 28, "brainpoolP512r1"),
            (NBTLS_SYS_NID_X25519, 29, "x25519"),
            (NBTLS_SYS_NID_X448, 30, "x448"),
            (
                NBTLS_SYS_NID_brainpoolP256r1tls13,
                31,
                "brainpoolP256r1tls13",
            ),
            (
                NBTLS_SYS_NID_brainpoolP384r1tls13,
                32,
                "brainpoolP384r1tls13",
            ),
            (
                NBTLS_SYS_NID_brainpoolP512r1tls13,
                33,
                "brainpoolP512r1tls13",
            ),
            (NBTLS_SYS_NID_ffdhe2048, 256, "ffdhe2048"),
            (NBTLS_SYS_NID_ffdhe3072, 257, "ffdhe3072"),
            (NBTLS_SYS_NID_ffdhe4096, 258, "ffdhe4096"),
            (NBTLS_SYS_NID_ffdhe6144, 259, "ffdhe6144"),
            (NBTLS_SYS_NID_ffdhe8192, 260, "ffdhe8192"),
        ];
        let z = open();
        let calls = |k| nbtls_model_calls(k);
        let before = [
            calls(K_HANDSHAKE),
            calls(K_READ),
            calls(K_WRITE),
            calls(K_SHUTDOWN),
        ];
        for (nid, id, name) in nids {
            nbtls_model_set_group(nid);
            assert_eq!(nbtls_group(z.0), id, "NID → {name}");
            assert_eq!(gname(id).as_deref(), Some(name));
        }
        for (cp, name) in [
            (512u16, "MLKEM512"),
            (513, "MLKEM768"),
            (514, "MLKEM1024"),
            (4587, "SecP256r1MLKEM768"),
            (4588, "X25519MLKEM768"),
            (4589, "SecP384r1MLKEM1024"),
        ] {
            nbtls_model_set_group(NBTLS_SYS_TLSEXT_NID_UNKNOWN | cp as libc::c_int);
            assert_eq!(nbtls_group(z.0), cp, "{name}");
            assert_eq!(gname(cp).as_deref(), Some(name));
        }
        // an unlisted codepoint still comes through; it has no name
        nbtls_model_set_group(NBTLS_SYS_TLSEXT_NID_UNKNOWN | 0x11ee);
        assert_eq!(nbtls_group(z.0), 0x11ee);
        assert_eq!(gname(0x11ee), None);
        for v in [0, -1, 12345] {
            nbtls_model_set_group(v);
            assert_eq!(nbtls_group(z.0), 0, "{v}: none / unknown NID");
        }
        assert_eq!(gname(0), None);
        assert_eq!(nbtls_group(std::ptr::null()), 0);
        let after = [
            calls(K_HANDSHAKE),
            calls(K_READ),
            calls(K_WRITE),
            calls(K_SHUTDOWN),
        ];
        assert_eq!(before, after, "G1: no I/O");
        assert_eq!(nbtls_model_errq(), 0, "M6");
    }
}

/// M6 also applies to metadata-only queries, with or without a session.
#[test]
fn m6_metadata_queries_clear_error_queue() {
    unsafe {
        nbtls_model_reset();
        nbtls_model_set_errq(0xBAD);
        let _ = nbtls_abi_version();
        assert_eq!(nbtls_model_errq(), 0, "abi_version");
        nbtls_model_set_errq(0xBAD);
        let _ = nbtls_features();
        assert_eq!(nbtls_model_errq(), 0, "features");
        for id in [23, 0xffff] {
            nbtls_model_set_errq(0xBAD);
            let _ = nbtls_group_name(id);
            assert_eq!(nbtls_model_errq(), 0, "group_name({id})");
        }
    }
}
