// SPDX-License-Identifier: MIT
//! Rust binding for nbtls (see nbtls's CONTRACT.md, section "Bindings").
//!
//! Guarantees added on top of the C ABI:
//! - O1/O4 by construction: [`Session`] owns the caller's `Ssl` and the fd's
//!   owner; drop order is `nbtls_free`, then the `Ssl`, then the fd owner.
//! - O4 by type: the SSL is only reachable as `&SslRef` (OpenSSL's mutating
//!   setters need `&mut`; I/O lives on `SslStream`, which is never built).
//! - O2 by type: `Session` is `Send` but not `Sync`.
//! - O3 inside [`TlsStream`]: after `NBTLS_WANT_*` on a write, the pending bytes
//!   are copied into an owned buffer and retried verbatim, so callers get
//!   ordinary `AsyncWrite` semantics.
//!
//! `unsafe` is confined to the FFI calls in [`Session`] and the `Send` impl.
//!
//! With the cargo feature `quic`, [`quic`] wraps nbtls's QUIC part (`nbtls_quic.h`).

use std::borrow::BorrowMut;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Wake, Waker};

use foreign_types::ForeignType;
use openssl::ssl::{Ssl, SslRef};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;

mod sys {
    use libc::{c_char, c_int, c_void, size_t};
    #[repr(C)]
    pub struct nbtls_session {
        _opaque: [u8; 0],
    }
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
    pub const NBTLS_F_KTLS: u32 = 1;
    pub const NBTLS_F_KTLS_TLS12: u32 = 2;
    pub const NBTLS_KTLS_TX: u32 = 1;
    pub const NBTLS_KTLS_RX: u32 = 2;
    pub const NBTLS_ABI_VERSION: u32 = 1;
    pub const NBTLS_ERROR_MAX: usize = 256;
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

#[cfg(feature = "quic")]
pub mod quic;

/// Largest chunk nbtls hands to one SSL_write_ex (CONTRACT S6; 16 KiB for a
/// TLS 1.3 session, W1).
pub const MAX_WRITE: usize = 64 * 1024;

/// Kernel TLS mode (CONTRACT K1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Ktls {
    /// Never.
    Off,
    /// Only when TLS 1.2 is negotiated; TLS 1.3 stays in userland (KeyUpdate-safe). Recommended.
    #[default]
    Tls12,
    /// Experimental: any version; a TLS 1.3 KeyUpdate ends the session (FreeBSD KTLS cannot rekey, K4).
    Full,
}

impl Ktls {
    fn flags(self) -> u32 {
        match self {
            Ktls::Off => 0,
            Ktls::Tls12 => sys::NBTLS_F_KTLS_TLS12,
            Ktls::Full => sys::NBTLS_F_KTLS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

/// Non-OK result of a nbtls call (`nbtls_status` minus `NBTLS_OK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    Read,
    Write,
    /// Only from `read`: retry once the fd is readable or writable, whichever comes first (CONTRACT W1, S11).
    Either,
}

#[derive(Debug)]
pub enum Error {
    /// `nbtls_new` refused (the SSL already has a BIO, bad fd, allocation failure, ABI mismatch).
    New(&'static str),
    /// Peer sent close_notify (read side).
    Eof,
    /// Transport closed without close_notify (CONTRACT E2).
    Truncated { errno: i32, detail: String },
    /// Fatal TLS / system error (session is FAILED).
    Fatal { errno: i32, detail: String },
    /// Contract violation detected by nbtls — a bug in this binding or its caller.
    Misuse,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::New(why) => write!(f, "nbtls_new: {why}"),
            Error::Eof => write!(f, "TLS close_notify"),
            Error::Truncated { detail, .. } => write!(f, "TLS stream truncated: {detail}"),
            Error::Fatal { detail, .. } => write!(f, "TLS error: {detail}"),
            Error::Misuse => write!(f, "nbtls contract violation (misuse)"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match &e {
            Error::Eof | Error::Truncated { .. } => io::ErrorKind::UnexpectedEof,
            Error::Misuse | Error::New(_) => io::ErrorKind::InvalidInput,
            Error::Fatal { .. } => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}

/// Ok, would block, or failed.
pub type Step<T> = Result<Result<T, Want>, Error>;

/// One nbtls session. Synchronous, non-blocking; see [`TlsStream`] for tokio.
pub struct Session<T: AsRawFd> {
    // Field order = drop order after Drop::drop ran nbtls_free: Ssl, then io.
    core: Core,
    io: T,
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

/// The nbtls handle and the caller's SSL: everything a call into nbtls uses.
/// Apart from the fd owner, so the tokio adapter can hold `&TcpStream` while
/// it calls nbtls (the call runs inside `TcpStream::try_io`).
struct Core {
    raw: *mut sys::nbtls_session,
    ssl: Ssl,
}

// SAFETY: CONTRACT O2 allows a session to move between threads between calls;
// all methods take &mut self or &self, and the type is !Sync (PhantomData<Cell>),
// so no two threads can call into one session at the same time.
unsafe impl<T: AsRawFd + Send> Send for Session<T> {}

impl<T: AsRawFd> Session<T> {
    /// `ssl` must have no BIO yet. nbtls takes its own reference (CONTRACT M1);
    /// the binding keeps the caller's reference and only lends `&SslRef` out.
    pub fn new(ssl: Ssl, io: T, role: Role, ktls: Ktls) -> Result<Session<T>, Error> {
        // SAFETY: plain query.
        if unsafe { sys::nbtls_abi_version() } != sys::NBTLS_ABI_VERSION {
            return Err(Error::New("ABI version mismatch"));
        }
        let role = match role {
            Role::Server => sys::NBTLS_ROLE_SERVER,
            Role::Client => sys::NBTLS_ROLE_CLIENT,
        };
        let flags = ktls.flags();
        // SAFETY: ssl is a live SSL*; nbtls takes its own reference and never consumes ours (M1);
        // the fd stays open as long as `io`, which this Session owns (O1).
        let raw = unsafe { sys::nbtls_new(ssl.as_ptr().cast(), io.as_raw_fd(), role, flags) };
        if raw.is_null() {
            return Err(Error::New(
                "refused (SSL already has a BIO, bad fd, or allocation failure)",
            ));
        }
        Ok(Session {
            core: Core { raw, ssl },
            io,
            _not_sync: PhantomData,
        })
    }

    /// Read-only view of the caller's SSL (ALPN, verify result, peer cert, …). CONTRACT O4.
    pub fn ssl(&self) -> &SslRef {
        &self.core.ssl
    }

    pub fn io(&self) -> &T {
        &self.io
    }

    fn io_mut(&mut self) -> &mut T {
        &mut self.io
    }

    pub fn handshake(&mut self) -> Step<()> {
        self.core.handshake()
    }

    /// `Ok(Ok(n))` with n ≥ 1, or n = 0 iff `buf` is empty (CONTRACT S7).
    pub fn read(&mut self, buf: &mut [u8]) -> Step<usize> {
        self.core.read(buf)
    }

    /// Low-level write; after `Want`, retry with the same bytes (O3). [`TlsStream`] does that for you.
    pub fn write(&mut self, buf: &[u8]) -> Step<usize> {
        self.core.write(buf)
    }

    pub fn shutdown(&mut self) -> Step<()> {
        self.core.shutdown()
    }

    /// "tx+rx", "tx", "rx" or "off" (CONTRACT K2).
    pub fn ktls(&self) -> &'static str {
        self.core.ktls()
    }

    pub fn last_error(&self) -> String {
        self.core.last_error()
    }

    pub fn last_errno(&self) -> i32 {
        self.core.last_errno()
    }

    /// Negotiated key exchange group, IANA codepoint (CONTRACT G1).
    pub fn group(&self) -> Option<u16> {
        self.core.group()
    }
}

impl Core {
    fn status<R>(&self, st: libc::c_int, ok: R) -> Step<R> {
        match st {
            sys::NBTLS_OK => Ok(Ok(ok)),
            sys::NBTLS_WANT_READ => Ok(Err(Want::Read)),
            sys::NBTLS_WANT_WRITE => Ok(Err(Want::Write)),
            sys::NBTLS_WANT_EITHER => Ok(Err(Want::Either)),
            sys::NBTLS_EOF => Err(Error::Eof),
            sys::NBTLS_TRUNCATED => Err(Error::Truncated {
                errno: self.last_errno(),
                detail: self.last_error(),
            }),
            sys::NBTLS_MISUSE => Err(Error::Misuse),
            sys::NBTLS_ERROR => Err(Error::Fatal {
                errno: self.last_errno(),
                detail: self.last_error(),
            }),
            other => Err(Error::Fatal {
                errno: 0,
                detail: format!("unknown nbtls_status {other}"),
            }),
        }
    }

    pub fn handshake(&mut self) -> Step<()> {
        // SAFETY: raw is live until Drop.
        let st = unsafe { sys::nbtls_handshake(self.raw) };
        self.status(st, ())
    }

    /// `Ok(Ok(n))` with n ≥ 1, or n = 0 iff `buf` is empty (CONTRACT S7).
    pub fn read(&mut self, buf: &mut [u8]) -> Step<usize> {
        let mut n = 0usize;
        // SAFETY: buf is valid for buf.len() bytes for the call (O5); nbtls writes only inside it (M3).
        let st = unsafe { sys::nbtls_read(self.raw, buf.as_mut_ptr(), buf.len(), &mut n) };
        self.status(st, n)
    }

    /// Low-level write; after `Want`, retry with the same bytes (O3). [`TlsStream`] does that for you.
    pub fn write(&mut self, buf: &[u8]) -> Step<usize> {
        let mut n = 0usize;
        // SAFETY: buf is valid for buf.len() bytes for the call (O5); nbtls reads only inside it (M4).
        let st = unsafe { sys::nbtls_write(self.raw, buf.as_ptr(), buf.len(), &mut n) };
        self.status(st, n)
    }

    pub fn shutdown(&mut self) -> Step<()> {
        // SAFETY: raw is live until Drop.
        let st = unsafe { sys::nbtls_shutdown(self.raw) };
        self.status(st, ())
    }

    /// "tx+rx", "tx", "rx" or "off" (CONTRACT K2).
    pub fn ktls(&self) -> &'static str {
        // SAFETY: raw is live until Drop.
        let k = unsafe { sys::nbtls_ktls(self.raw) };
        match (k & sys::NBTLS_KTLS_TX != 0, k & sys::NBTLS_KTLS_RX != 0) {
            (true, true) => "tx+rx",
            (true, false) => "tx",
            (false, true) => "rx",
            _ => "off",
        }
    }

    pub fn last_error(&self) -> String {
        let mut b = [0u8; sys::NBTLS_ERROR_MAX];
        // SAFETY: nbtls writes at most len bytes, NUL-terminates and returns the
        // count written, which is < len (M7); the min() only guards a broken library.
        let n = unsafe { sys::nbtls_last_error(self.raw, b.as_mut_ptr().cast(), b.len()) };
        String::from_utf8_lossy(&b[..n.min(b.len() - 1)]).into_owned()
    }

    pub fn last_errno(&self) -> i32 {
        // SAFETY: raw is live until Drop.
        unsafe { sys::nbtls_last_errno(self.raw) }
    }

    /// Negotiated key exchange group as its IANA codepoint; None before one is
    /// chosen (CONTRACT G1).
    pub fn group(&self) -> Option<u16> {
        // SAFETY: raw is live until Drop.
        std::num::NonZeroU16::new(unsafe { sys::nbtls_group(self.raw) }).map(|g| g.get())
    }
}

/// The IANA registry's name of a key exchange group codepoint, for display
/// (CONTRACT G2); None for a codepoint nbtls does not list.
pub fn group_name(id: u16) -> Option<&'static str> {
    // SAFETY: NULL or a static NUL-terminated ASCII string (G2).
    let p = unsafe { sys::nbtls_group_name(id) };
    (!p.is_null()).then(|| {
        unsafe { std::ffi::CStr::from_ptr(p) }
            .to_str()
            .expect("ASCII")
    })
}

impl<T: AsRawFd> Drop for Session<T> {
    fn drop(&mut self) {
        // SAFETY: raw came from nbtls_new and is freed exactly once; the Ssl and the
        // fd owner are dropped after this (field order), as CONTRACT O1/O4 require.
        unsafe { sys::nbtls_free(self.core.raw) };
    }
}

// ---------------------------------------------------------------- tokio

/// tokio adapter: `AsyncRead + AsyncWrite` over a [`Session`] on a tokio
/// `TcpStream` (owned or `&mut`). Waits only after nbtls said `WANT_*` and clears
/// exactly that readiness (CONTRACT O6, S10), so edge-triggered mio is safe.
///
/// Like any buffered `AsyncWrite`, `poll_write` may report bytes that are not
/// sent yet: when the socket is full, nbtls has started on them (O3) and they
/// go out on the next write, `flush` or `shutdown`, not on a read. Flush before
/// waiting for the peer to answer (with TLS 1.2, OpenSSL keeps that record).
pub struct TlsStream<T: BorrowMut<TcpStream>> {
    s: Session<Fd<T>>,
    /// O3: bytes nbtls has started to write (after WANT_*), retried verbatim.
    pending: Vec<u8>,
    shutdown_done: bool,
    readable: Arc<Waiting>,
    writable: Arc<Waiting>,
}

/// Which half of the stream waits: with `tokio::io::split` they may be two tasks.
#[derive(Clone, Copy)]
enum Half {
    Read,
    Write,
}

/// The tasks waiting for one readiness direction of the socket. tokio keeps one
/// waker per direction (the last one polled), but a read may wait for
/// writability too (W1) and must not displace the writer: tokio gets this one,
/// which wakes both.
#[derive(Default)]
struct Waiting(Mutex<[Option<Waker>; 2]>);

impl Waiting {
    /// Register `cx`'s task as `half`; `poll` polls tokio with the waker for both.
    fn poll<R>(
        self: &Arc<Self>,
        half: Half,
        cx: &mut Context<'_>,
        poll: impl FnOnce(&mut Context<'_>) -> Poll<R>,
    ) -> Poll<R> {
        self.0.lock().unwrap()[half as usize] = Some(cx.waker().clone());
        poll(&mut Context::from_waker(&Waker::from(self.clone())))
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        let waiting = std::mem::take(&mut *self.0.lock().unwrap());
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

/// Owner of the tokio socket, seen as a raw fd by [`Session`].
pub struct Fd<T>(T);
impl<T: BorrowMut<TcpStream>> AsRawFd for Fd<T> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.borrow().as_raw_fd()
    }
}

impl<T: BorrowMut<TcpStream>> TlsStream<T> {
    fn new(ssl: Ssl, tcp: T, role: Role, ktls: Ktls) -> Result<Self, Error> {
        Ok(TlsStream {
            s: Session::new(ssl, Fd(tcp), role, ktls)?,
            pending: Vec::new(),
            shutdown_done: false,
            readable: Arc::default(),
            writable: Arc::default(),
        })
    }

    /// Server-side handshake.
    pub async fn accept(ssl: Ssl, tcp: T, ktls: Ktls) -> Result<Self, Error> {
        let mut t = Self::new(ssl, tcp, Role::Server, ktls)?;
        std::future::poll_fn(|cx| t.poll_step(Half::Read, cx, |s| s.handshake())).await?;
        Ok(t)
    }

    /// Client-side handshake.
    pub async fn connect(ssl: Ssl, tcp: T, ktls: Ktls) -> Result<Self, Error> {
        let mut t = Self::new(ssl, tcp, Role::Client, ktls)?;
        std::future::poll_fn(|cx| t.poll_step(Half::Read, cx, |s| s.handshake())).await?;
        Ok(t)
    }

    pub fn ssl(&self) -> &SslRef {
        self.s.ssl()
    }

    pub fn ktls(&self) -> &'static str {
        self.s.ktls()
    }

    /// Negotiated protocol version, e.g. "TLSv1.3".
    pub fn version(&self) -> &'static str {
        self.s.ssl().version_str()
    }

    /// Negotiated key exchange group, IANA codepoint (CONTRACT G1).
    pub fn group(&self) -> Option<u16> {
        self.s.group()
    }

    /// Drive one nbtls operation to completion against tokio readiness.
    ///
    /// Try first (O6). After `Want`, the operation is tried again inside
    /// `TcpStream::try_io`, which takes tokio's readiness tick before the call
    /// and clears only that tick on `WouldBlock`: an event that arrives during
    /// or after the call (data behind nbtls's EAGAIN) stays, and the wait below
    /// returns at once. Clearing readiness after the failed call instead loses
    /// such an event under edge-triggered kqueue, and the task sleeps on bytes
    /// already in the socket (seen: a handshake and echoes that never finished).
    fn poll_step<R>(
        &mut self,
        half: Half,
        cx: &mut Context<'_>,
        mut op: impl FnMut(&mut Core) -> Step<R>,
    ) -> Poll<Result<R, Error>> {
        let Session { core, io, .. } = &mut self.s;
        let tcp: &TcpStream = io.0.borrow();
        let mut want = match op(core)? {
            Ok(v) => return Poll::Ready(Ok(v)),
            Err(w) => w,
        };
        loop {
            // one direction at a time: try_io with both never runs the call
            // (tokio's Interest::mask is empty for a combination)
            let interests: &[Interest] = match want {
                Want::Read => &[Interest::READABLE],
                Want::Write => &[Interest::WRITABLE],
                Want::Either => &[Interest::READABLE, Interest::WRITABLE],
            };
            let mut got = None;
            for &interest in interests {
                // Err(WouldBlock): readiness not set, or set and now cleared because the
                // call wanted the same again (S10: nbtls saw EAGAIN).
                let _ = tcp.try_io(interest, || match op(core) {
                    Ok(Err(w)) if w == want => Err(io::ErrorKind::WouldBlock.into()),
                    other => {
                        got = Some(other);
                        Ok(())
                    }
                });
                if got.is_some() {
                    break;
                }
            }
            match got {
                Some(Ok(Ok(v))) => return Poll::Ready(Ok(v)),
                Some(Ok(Err(w))) => want = w, // something else now
                Some(Err(e)) => return Poll::Ready(Err(e)),
                None => {
                    let mut ready = Poll::Pending;
                    if want != Want::Write {
                        ready = self.readable.poll(half, cx, |cx| tcp.poll_read_ready(cx));
                    }
                    if want != Want::Read && ready.is_pending() {
                        ready = self.writable.poll(half, cx, |cx| tcp.poll_write_ready(cx));
                    }
                    if let Err(e) = ready!(ready) {
                        return Poll::Ready(Err(Error::Fatal {
                            errno: e.raw_os_error().unwrap_or(0),
                            detail: e.to_string(),
                        }));
                    }
                }
            }
        }
    }

    /// Finish the bytes nbtls already started on (O3).
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while !self.pending.is_empty() {
            let mut pending = std::mem::take(&mut self.pending);
            let r = self.poll_step(Half::Write, cx, |s| s.write(&pending));
            match r {
                Poll::Ready(Ok(n)) => {
                    pending.drain(..n);
                    self.pending = pending;
                }
                other => {
                    self.pending = pending;
                    return other.map(|r| r.map(|_| ()));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: BorrowMut<TcpStream> + Unpin> AsyncRead for TlsStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let dst = buf.initialize_unfilled();
        if dst.is_empty() {
            return Poll::Ready(Ok(()));
        }
        match ready!(this.poll_step(Half::Read, cx, |s| s.read(dst))) {
            Ok(n) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Err(Error::Eof) => Poll::Ready(Ok(())), // clean end of stream
            Err(e) => Poll::Ready(Err(e.into())),
        }
    }
}

impl<T: BorrowMut<TcpStream> + Unpin> AsyncWrite for TlsStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx)).map_err(io::Error::from)?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &data[..data.len().min(MAX_WRITE)];
        match this.s.write(chunk).map_err(io::Error::from)? {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(_) => {
                // nbtls has started on `chunk`: own it and retry it verbatim (O3)
                this.pending.extend_from_slice(chunk);
                let _ = this.poll_pending(cx); // registers the waker if still blocked
                Poll::Ready(Ok(chunk.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_pending(cx).map_err(io::Error::from)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx)).map_err(io::Error::from)?;
        if !this.shutdown_done {
            match ready!(this.poll_step(Half::Write, cx, |s| s.shutdown())) {
                Ok(()) | Err(Error::Truncated { .. }) | Err(Error::Eof) => {
                    this.shutdown_done = true
                }
                Err(e) => return Poll::Ready(Err(e.into())),
            }
        }
        Pin::new(this.s.io_mut().0.borrow_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod type_guarantees {
    use super::*;
    // O2: Send but not Sync
    static_assertions::assert_impl_all!(Session<std::net::TcpStream>: Send);
    static_assertions::assert_not_impl_any!(Session<std::net::TcpStream>: Sync);
    static_assertions::assert_not_impl_any!(TlsStream<TcpStream>: Sync);
}
