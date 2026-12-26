// SPDX-License-Identifier: BSD-2-Clause
//! Conformance helpers: the nbtls C ABI as declared in ../include/nbtls.h, plus a
//! poll(2)-based driver for NBTLS_WANT_*. Tests live in tests/.
//! (Declarations are hand-written from nbtls.h; see VERIFICATION.md "audit".)
#![allow(non_camel_case_types)]

use std::os::fd::RawFd;
use std::time::{Duration, Instant};

pub mod sys {
    use libc::{c_char, c_int, c_void, size_t};

    #[repr(C)]
    pub struct nbtls_session {
        _opaque: [u8; 0],
    }

    pub const NBTLS_ABI_VERSION: u32 = 1;
    pub const NBTLS_ERROR_MAX: u32 = 256;
    pub const NBTLS_OK: c_int = 0;
    pub const NBTLS_WANT_READ: c_int = 1;
    pub const NBTLS_WANT_WRITE: c_int = 2;
    pub const NBTLS_WANT_EITHER: c_int = 7;
    pub const NBTLS_EOF: c_int = 3;
    pub const NBTLS_TRUNCATED: c_int = 4;
    pub const NBTLS_ERROR: c_int = 5;
    pub const NBTLS_MISUSE: c_int = 6;
    pub const NBTLS_ROLE_SERVER: c_int = 0;
    pub const NBTLS_ROLE_CLIENT: c_int = 1;
    pub const NBTLS_F_KTLS: u32 = 0x1;
    pub const NBTLS_F_KTLS_TLS12: u32 = 0x2;
    pub const NBTLS_KTLS_TX: u32 = 0x1;
    pub const NBTLS_KTLS_RX: u32 = 0x2;

    extern "C" {
        pub fn nbtls_abi_version() -> u32;
        pub fn nbtls_new(
            ssl: *mut c_void,
            fd: c_int,
            role: c_int,
            flags: u32,
        ) -> *mut nbtls_session;
        pub fn nbtls_free(s: *mut nbtls_session);
        pub fn nbtls_handshake(s: *mut nbtls_session) -> c_int;
        pub fn nbtls_read(
            s: *mut nbtls_session,
            buf: *mut u8,
            len: size_t,
            out_n: *mut size_t,
        ) -> c_int;
        pub fn nbtls_write(
            s: *mut nbtls_session,
            buf: *const u8,
            len: size_t,
            out_n: *mut size_t,
        ) -> c_int;
        pub fn nbtls_shutdown(s: *mut nbtls_session) -> c_int;
        pub fn nbtls_ktls(s: *const nbtls_session) -> u32;
        pub fn nbtls_last_error(s: *const nbtls_session, buf: *mut c_char, len: size_t) -> size_t;
        pub fn nbtls_last_errno(s: *const nbtls_session) -> c_int;
        pub fn nbtls_group(s: *const nbtls_session) -> u16;
        pub fn nbtls_group_name(id: u16) -> *const c_char;
    }
}

pub fn status_name(s: libc::c_int) -> &'static str {
    match s {
        sys::NBTLS_OK => "OK",
        sys::NBTLS_WANT_READ => "WANT_READ",
        sys::NBTLS_WANT_WRITE => "WANT_WRITE",
        sys::NBTLS_WANT_EITHER => "WANT_EITHER",
        sys::NBTLS_EOF => "EOF",
        sys::NBTLS_TRUNCATED => "TRUNCATED",
        sys::NBTLS_ERROR => "ERROR",
        sys::NBTLS_MISUSE => "MISUSE",
        _ => "?",
    }
}

/// How to wait after NBTLS_WANT_*. `NBTLS_DRIVER=poll` (default, level-triggered)
/// or `NBTLS_DRIVER=kqueue` (FreeBSD, EV_CLEAR = edge-triggered, readiness
/// cached and cleared on WANT like tokio/mio). The edge driver hangs (→ panic
/// at the deadline) if nbtls reports WANT_* while the socket still holds what it
/// needs (S10).
pub struct Waiter {
    kind: Kind,
}

enum Kind {
    Poll,
    #[cfg(target_os = "freebsd")]
    Kqueue {
        kq: RawFd,
        registered: Option<RawFd>,
        read_ready: bool,
        write_ready: bool,
    },
}

impl Waiter {
    pub fn from_env() -> Waiter {
        match std::env::var("NBTLS_DRIVER").as_deref() {
            Ok("kqueue") => Waiter::kqueue(),
            Ok("poll") | Err(_) => Waiter { kind: Kind::Poll },
            Ok(other) => panic!("NBTLS_DRIVER={other}: expected poll or kqueue"),
        }
    }

    #[cfg(target_os = "freebsd")]
    pub fn kqueue() -> Waiter {
        let kq = unsafe { libc::kqueue() };
        assert!(kq >= 0, "kqueue: {}", std::io::Error::last_os_error());
        Waiter {
            kind: Kind::Kqueue {
                kq,
                registered: None,
                read_ready: false,
                write_ready: false,
            },
        }
    }
    #[cfg(not(target_os = "freebsd"))]
    pub fn kqueue() -> Waiter {
        panic!("NBTLS_DRIVER=kqueue needs FreeBSD")
    }

    pub fn name(&self) -> &'static str {
        match self.kind {
            Kind::Poll => "poll",
            #[cfg(target_os = "freebsd")]
            Kind::Kqueue { .. } => "kqueue",
        }
    }

    /// Block until `fd` is ready for `st` (NBTLS_WANT_*) or `left` passes.
    fn wait(&mut self, fd: RawFd, st: libc::c_int, left: Duration) {
        let want_read = st != sys::NBTLS_WANT_WRITE;
        let want_write = st != sys::NBTLS_WANT_READ;
        match &mut self.kind {
            Kind::Poll => {
                let mut events = 0;
                if want_read {
                    events |= libc::POLLIN;
                }
                if want_write {
                    events |= libc::POLLOUT;
                }
                let mut p = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                unsafe { libc::poll(&mut p, 1, left.as_millis().min(i32::MAX as u128) as i32) };
            }
            #[cfg(target_os = "freebsd")]
            Kind::Kqueue {
                kq,
                registered,
                read_ready,
                write_ready,
            } => {
                let kev = |filter: i16, flags: u16| libc::kevent {
                    ident: fd as libc::uintptr_t,
                    filter,
                    flags,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                    ext: [0; 4],
                };
                if *registered != Some(fd) {
                    let ch = [
                        kev(libc::EVFILT_READ, libc::EV_ADD | libc::EV_CLEAR),
                        kev(libc::EVFILT_WRITE, libc::EV_ADD | libc::EV_CLEAR),
                    ];
                    let r = unsafe {
                        libc::kevent(
                            *kq,
                            ch.as_ptr(),
                            2,
                            std::ptr::null_mut(),
                            0,
                            std::ptr::null(),
                        )
                    };
                    assert_eq!(r, 0, "kevent register: {}", std::io::Error::last_os_error());
                    *registered = Some(fd);
                }
                // nbtls just said EAGAIN there: forget that readiness.
                if want_read {
                    *read_ready = false;
                }
                if want_write {
                    *write_ready = false;
                }
                let deadline = Instant::now() + left;
                let mut first = true;
                loop {
                    if (want_read && *read_ready) || (want_write && *write_ready) {
                        return;
                    }
                    // first pass: collect edges already queued; then block
                    let left = if first {
                        Duration::ZERO
                    } else {
                        deadline.saturating_duration_since(Instant::now())
                    };
                    if !first && left.is_zero() {
                        return; // caller's deadline check reports the hang
                    }
                    first = false;
                    let ts = libc::timespec {
                        tv_sec: left.as_secs() as _,
                        tv_nsec: left.subsec_nanos() as _,
                    };
                    let mut out: [libc::kevent; 4] = unsafe { std::mem::zeroed() };
                    let n =
                        unsafe { libc::kevent(*kq, std::ptr::null(), 0, out.as_mut_ptr(), 4, &ts) };
                    for e in &out[..n.max(0) as usize] {
                        if e.filter == libc::EVFILT_READ {
                            *read_ready = true;
                        } else if e.filter == libc::EVFILT_WRITE {
                            *write_ready = true;
                        }
                    }
                }
            }
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        #[cfg(target_os = "freebsd")]
        if let Kind::Kqueue { kq, .. } = self.kind {
            unsafe { libc::close(kq) };
        }
    }
}

/// Retry `f` while it returns NBTLS_WANT_*, waiting with `w`. Panics after `limit`.
pub fn drive_with(
    w: &mut Waiter,
    fd: RawFd,
    limit: Duration,
    mut f: impl FnMut() -> libc::c_int,
) -> libc::c_int {
    let start = Instant::now();
    loop {
        let st = f();
        if ![
            sys::NBTLS_WANT_READ,
            sys::NBTLS_WANT_WRITE,
            sys::NBTLS_WANT_EITHER,
        ]
        .contains(&st)
        {
            return st;
        }
        let left = limit.checked_sub(start.elapsed()).unwrap_or_else(|| {
            panic!(
                "drive[{}]: still {} after {limit:?} (S10 / liveness)",
                w.name(),
                status_name(st)
            )
        });
        w.wait(fd, st, left);
    }
}

/// Level-triggered convenience wrapper.
pub fn drive(fd: RawFd, limit: Duration, f: impl FnMut() -> libc::c_int) -> libc::c_int {
    drive_with(&mut Waiter { kind: Kind::Poll }, fd, limit, f)
}
