// SPDX-License-Identifier: BSD-2-Clause
//! Black-box conformance through nbtls.h only. Property IDs refer to CONTRACT.md.
//! The peer is userland OpenSSL (rust `openssl`, blocking socket, own thread).

mod common;

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use common::*;
use foreign_types::ForeignTypeRef;
use nbtls_conformance::sys::*;
use nbtls_conformance::{drive_with, status_name, Waiter};
use openssl::ssl::{Ssl, SslStream};
use openssl_sys as ffi;

const T: Duration = Duration::from_secs(20);

extern "C" {
    fn SSL_get_options(ssl: *const ffi::SSL) -> u64;
}

/// nbtls session + the caller's own SSL reference + the nbtls-side socket.
struct Nb {
    s: *mut nbtls_session,
    ssl: Ssl,
    sock: TcpStream,
    waiter: RefCell<Waiter>,
}

impl Drop for Nb {
    fn drop(&mut self) {
        unsafe { nbtls_free(self.s) };
    }
}

impl Nb {
    fn fd(&self) -> i32 {
        self.sock.as_raw_fd()
    }
    fn drive(&self, f: impl FnMut() -> libc::c_int) -> libc::c_int {
        drive_with(&mut self.waiter.borrow_mut(), self.fd(), T, f)
    }
    fn handshake(&self) -> libc::c_int {
        self.drive(|| unsafe { nbtls_handshake(self.s) })
    }
    fn read_some(&self, buf: &mut [u8]) -> (libc::c_int, usize) {
        let mut n = usize::MAX;
        let st = self.drive(|| unsafe { nbtls_read(self.s, buf.as_mut_ptr(), buf.len(), &mut n) });
        (st, n)
    }
    fn write_all(&self, mut data: &[u8]) {
        while !data.is_empty() {
            let mut n = 0usize;
            let st =
                self.drive(|| unsafe { nbtls_write(self.s, data.as_ptr(), data.len(), &mut n) });
            assert_eq!(st, NBTLS_OK, "nbtls_write: {}", status_name(st));
            assert!(n >= 1 && n <= data.len(), "S6: n={n} len={}", data.len());
            data = &data[n..];
        }
    }
    fn read_exact(&self, want: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(want);
        let mut buf = vec![0u8; 64 << 10];
        while out.len() < want {
            let (st, n) = self.read_some(&mut buf);
            assert_eq!(st, NBTLS_OK, "nbtls_read: {}", status_name(st));
            assert!(n >= 1, "S7: OK with 0");
            out.extend_from_slice(&buf[..n]);
        }
        out
    }
    fn last_error(&self) -> String {
        let mut b = [0u8; NBTLS_ERROR_MAX as usize];
        let n = unsafe { nbtls_last_error(self.s, b.as_mut_ptr().cast(), b.len()) };
        assert!(n < b.len() && b[n] == 0, "M7: n={n}");
        String::from_utf8_lossy(&b[..n]).into_owned()
    }
}

/// nbtls as server on one end of a TCP pair; the other end goes to the peer.
fn nbtls_server(flags: u32, ctx_opts: Opts) -> (Nb, TcpStream) {
    let (zs, ps) = tcp_pair();
    zs.set_nonblocking(true).unwrap();
    let ssl = Ssl::new(&server_ctx(ctx_opts)).unwrap();
    let s = unsafe {
        nbtls_new(
            ssl.as_ptr().cast(),
            zs.as_raw_fd(),
            NBTLS_ROLE_SERVER,
            flags,
        )
    };
    assert!(!s.is_null(), "nbtls_new returned NULL");
    (
        Nb {
            s,
            ssl,
            sock: zs,
            waiter: RefCell::new(Waiter::from_env()),
        },
        ps,
    )
}

/// Userland OpenSSL client on a blocking socket, run on a thread.
fn peer<R: Send + 'static>(
    sock: TcpStream,
    f: impl FnOnce(&mut SslStream<TcpStream>) -> R + Send + 'static,
) -> JoinHandle<R> {
    std::thread::spawn(move || {
        let ssl = Ssl::new(&client_ctx(Opts::default())).unwrap();
        let mut s = SslStream::new(ssl, sock).unwrap();
        s.connect().expect("peer handshake");
        f(&mut s)
    })
}

fn established(flags: u32) -> (Nb, TcpStream) {
    nbtls_server(flags, Opts::default())
}

// ---------------------------------------------------------------- ABI / M*

#[test]
fn abi_version() {
    assert_eq!(unsafe { nbtls_abi_version() }, NBTLS_ABI_VERSION);
}

/// M5
#[test]
fn m5_free_null_is_noop() {
    unsafe { nbtls_free(std::ptr::null_mut()) };
}

struct Flag(Arc<AtomicBool>);
impl Drop for Flag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// M1: failure leaves the caller's SSL untouched (no ref, no BIO, no options).
#[test]
fn m1_failure_changes_nothing() {
    let (a, _b) = tcp_pair();
    let ssl = socket_ssl(&server_ctx(Opts::default()), &a); // already has a BIO
    let rbio = unsafe { ffi::SSL_get_rbio(ssl.as_ptr()) };
    let opts = unsafe { SSL_get_options(ssl.as_ptr()) };
    let freed = Arc::new(AtomicBool::new(false));
    let idx = Ssl::new_ex_index::<Flag>().unwrap();
    let mut ssl = ssl;
    ssl.set_ex_data(idx, Flag(freed.clone()));
    let s = unsafe {
        nbtls_new(
            ssl.as_ptr().cast(),
            a.as_raw_fd(),
            NBTLS_ROLE_SERVER,
            NBTLS_F_KTLS,
        )
    };
    assert!(
        s.is_null(),
        "nbtls_new accepted an SSL that already has a BIO"
    );
    assert_eq!(unsafe { ffi::SSL_get_rbio(ssl.as_ptr()) }, rbio);
    assert_eq!(
        unsafe { SSL_get_options(ssl.as_ptr()) },
        opts,
        "options changed on failure"
    );
    drop(ssl);
    assert!(
        freed.load(Ordering::SeqCst),
        "nbtls kept a reference after failing"
    );
}

/// M1: on success nbtls holds its own reference; freeing is order-independent.
#[test]
fn m1_own_reference_either_order() {
    let idx = Ssl::new_ex_index::<Flag>().unwrap();
    for caller_first in [true, false] {
        let (a, _b) = tcp_pair();
        a.set_nonblocking(true).unwrap();
        let freed = Arc::new(AtomicBool::new(false));
        let mut ssl = Ssl::new(&server_ctx(Opts::default())).unwrap();
        ssl.set_ex_data(idx, Flag(freed.clone()));
        let s = unsafe { nbtls_new(ssl.as_ptr().cast(), a.as_raw_fd(), NBTLS_ROLE_SERVER, 0) };
        assert!(!s.is_null());
        if caller_first {
            drop(ssl);
            assert!(
                !freed.load(Ordering::SeqCst),
                "SSL freed while nbtls holds it"
            );
            unsafe { nbtls_free(s) };
        } else {
            unsafe { nbtls_free(s) };
            assert!(
                !freed.load(Ordering::SeqCst),
                "nbtls_free released the caller's reference"
            );
            drop(ssl);
        }
        assert!(freed.load(Ordering::SeqCst));
    }
}

/// M1: IGNORE_UNEXPECTED_EOF is cleared, KTLS option follows NBTLS_F_KTLS.
#[test]
fn m1_configures_options() {
    let (z, _p) = nbtls_server(
        0,
        Opts {
            ignore_unexpected_eof: true,
            ktls: true,
            ..Default::default()
        },
    );
    let o = unsafe { SSL_get_options(z.ssl.as_ptr()) };
    assert_eq!(
        o & openssl::ssl::SslOptions::IGNORE_UNEXPECTED_EOF.bits(),
        0,
        "IGNORE_UNEXPECTED_EOF not cleared"
    );
    assert_eq!(
        o & SSL_OP_ENABLE_KTLS,
        0,
        "KTLS enabled without NBTLS_F_KTLS"
    );
}

/// M2: fd stays open and its status flags are unchanged.
#[test]
fn m2_fd_untouched() {
    let (z, p) = established(0);
    let fd = z.fd();
    let before = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let t = peer(p, |s| s.write_all(b"x").unwrap());
    assert_eq!(z.handshake(), NBTLS_OK);
    t.join().unwrap();
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, before);
    let mut z = z;
    unsafe { nbtls_free(z.s) };
    z.s = std::ptr::null_mut(); // Drop then calls nbtls_free(NULL)
    assert_ne!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) },
        -1,
        "fd closed by nbtls"
    );
}

/// M3: nbtls_read stays inside buf[0..len) and sets out_n only on OK.
#[test]
fn m3_read_bounds() {
    let (z, p) = established(0);
    let t = peer(p, |s| s.write_all(&[0xAB; 100]).unwrap());
    assert_eq!(z.handshake(), NBTLS_OK);
    let mut big = vec![0x5Au8; 64];
    let mut n = 777usize;
    let st = z.drive(|| unsafe { nbtls_read(z.s, big.as_mut_ptr().add(16), 32, &mut n) });
    assert_eq!(st, NBTLS_OK);
    assert!((1..=32).contains(&n));
    assert!(
        big[..16].iter().all(|&b| b == 0x5A) && big[48..].iter().all(|&b| b == 0x5A),
        "wrote outside buf"
    );
    t.join().unwrap();
}

/// M6: the thread's OpenSSL error queue is empty after every nbtls call.
#[test]
fn m6_error_queue_clean() {
    let (z, p) = established(0);
    let t = peer(p, |s| drop(std::mem::replace(s.get_mut(), tcp_pair().0))); // vanish without close_notify
    assert_eq!(z.handshake(), NBTLS_OK);
    t.join().unwrap();
    let mut b = [0u8; 16];
    let (st, _) = z.read_some(&mut b);
    assert_eq!(st, NBTLS_TRUNCATED);
    assert_eq!(
        unsafe { ERR_peek_error() },
        0,
        "nbtls left errors in the queue"
    );
}

/// M7: nbtls_last_error writes at most len bytes and NUL-terminates.
#[test]
fn m7_last_error_bounds() {
    let (z, p) = established(0);
    let t = peer(p, |s| drop(std::mem::replace(s.get_mut(), tcp_pair().0)));
    assert_eq!(z.handshake(), NBTLS_OK);
    t.join().unwrap();
    let mut b = [0u8; 16];
    let _ = z.read_some(&mut b);
    let mut buf = [0xEEu8; 24];
    let n = unsafe { nbtls_last_error(z.s, buf.as_mut_ptr().add(4).cast(), 8) };
    assert_eq!(
        n, 7,
        "returns bytes written (< len), not the untruncated length"
    );
    assert_eq!(buf[4 + 7], 0, "not NUL-terminated at len-1");
    assert!(
        buf[..4].iter().all(|&x| x == 0xEE) && buf[12..].iter().all(|&x| x == 0xEE),
        "wrote outside buf"
    );
}

// ---------------------------------------------------------------- S*

/// S2: I/O before the handshake is MISUSE.
#[test]
fn s2_misuse_before_handshake() {
    let (z, _p) = established(0);
    let mut b = [0u8; 4];
    let mut n = 0;
    assert_eq!(
        unsafe { nbtls_read(z.s, b.as_mut_ptr(), 4, &mut n) },
        NBTLS_MISUSE
    );
    assert_eq!(
        unsafe { nbtls_write(z.s, b.as_ptr(), 4, &mut n) },
        NBTLS_MISUSE
    );
    assert_eq!(unsafe { nbtls_shutdown(z.s) }, NBTLS_MISUSE);
}

/// S1 + basic data both ways.
#[test]
fn s1_handshake_and_echo() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
        b
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    assert_eq!(
        unsafe { nbtls_handshake(z.s) },
        NBTLS_OK,
        "S1: handshake again"
    );
    assert_eq!(z.read_exact(4), b"ping");
    z.write_all(b"pong");
    assert_eq!(&t.join().unwrap(), b"pong");
}

/// S6/S7: zero-length read/write.
#[test]
fn s6_s7_zero_length() {
    let (z, p) = established(0);
    let t = peer(p, |_| ());
    assert_eq!(z.handshake(), NBTLS_OK);
    let mut n = 9usize;
    assert_eq!(
        unsafe { nbtls_write(z.s, [].as_ptr(), 0, &mut n) },
        NBTLS_OK
    );
    assert_eq!(n, 0);
    n = 9;
    assert_eq!(
        unsafe { nbtls_read(z.s, [].as_mut_ptr(), 0, &mut n) },
        NBTLS_OK
    );
    assert_eq!(n, 0);
    t.join().unwrap();
}

/// S4: close_notify → EOF, sticky.
#[test]
fn s4_eof_sticky() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        s.write_all(b"bye").unwrap();
        s.shutdown().unwrap();
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    assert_eq!(z.read_exact(3), b"bye");
    let mut b = [0u8; 8];
    for _ in 0..3 {
        let (st, _) = z.read_some(&mut b);
        assert_eq!(st, NBTLS_EOF, "got {}", status_name(st));
    }
    t.join().unwrap();
}

/// E2: FIN without close_notify → TRUNCATED (sticky), never EOF.
#[test]
fn e2_truncated_fin() {
    let (z, p) = established(0);
    let t = peer(p, |s| drop(std::mem::replace(s.get_mut(), tcp_pair().0)));
    assert_eq!(z.handshake(), NBTLS_OK);
    t.join().unwrap();
    let mut b = [0u8; 8];
    for _ in 0..2 {
        let (st, _) = z.read_some(&mut b);
        assert_eq!(st, NBTLS_TRUNCATED, "got {}", status_name(st));
    }
    assert!(!z.last_error().is_empty());
}

/// E2/E3: RST → TRUNCATED with errno ECONNRESET or EPIPE.
#[test]
fn e2_truncated_rst() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                s.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&l as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as u32,
            )
        };
        drop(std::mem::replace(s.get_mut(), tcp_pair().0));
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    t.join().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut b = [0u8; 8];
    let (st, _) = z.read_some(&mut b);
    assert_eq!(st, NBTLS_TRUNCATED, "got {}", status_name(st));
    // E1 maps both to TRUNCATED. FreeBSD reports ECONNRESET; Linux reports
    // EPIPE when the first OS call after the RST is a write (the TLS 1.3
    // server sends its NewSessionTickets lazily, on the first read).
    let e = unsafe { nbtls_last_errno(z.s) };
    assert!(e == libc::ECONNRESET || e == libc::EPIPE, "errno {e}");
}

/// S8: close_notify reaches the peer; then write is MISUSE, shutdown idempotent.
#[test]
fn s8_shutdown() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        let mut v = Vec::new();
        s.read_to_end(&mut v).map(|_| v) // Ok only on close_notify
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    z.write_all(b"last words");
    assert_eq!(z.drive(|| unsafe { nbtls_shutdown(z.s) }), NBTLS_OK);
    assert_eq!(unsafe { nbtls_shutdown(z.s) }, NBTLS_OK, "not idempotent");
    let mut n = 0;
    assert_eq!(
        unsafe { nbtls_write(z.s, b"x".as_ptr(), 1, &mut n) },
        NBTLS_MISUSE
    );
    assert_eq!(
        t.join().unwrap().expect("peer did not see close_notify"),
        b"last words"
    );
}

/// S8 (A6b): shutdown while a write is pending is MISUSE.
#[test]
fn s8_shutdown_refused_while_write_pending() {
    let (z, p) = established(0);
    let stop = Arc::new(AtomicBool::new(false));
    let st2 = stop.clone();
    let t = peer(p, move |_| {
        while !st2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }); // never reads
    assert_eq!(z.handshake(), NBTLS_OK);
    set_sndbuf(&z.sock, 8192);
    let chunk = vec![1u8; 64 << 10];
    let mut n = 0;
    let mut pending = false;
    for _ in 0..10_000 {
        match unsafe { nbtls_write(z.s, chunk.as_ptr(), chunk.len(), &mut n) } {
            NBTLS_OK => continue,
            NBTLS_WANT_WRITE => {
                pending = true;
                break;
            }
            other => panic!("nbtls_write: {}", status_name(other)),
        }
    }
    assert!(pending, "never blocked");
    assert_eq!(unsafe { nbtls_shutdown(z.s) }, NBTLS_MISUSE);
    stop.store(true, Ordering::SeqCst);
    t.join().unwrap();
}

/// S5/S6/K3: `size` bytes each way, byte-exact; `tiny` = 4 KiB send buffers on
/// both ends (below one TLS record: exercises WANT_WRITE / the retry path).
fn bulk(flags: u32, size: usize, tiny: bool) {
    let (z, p) = established(flags);
    let data: Arc<Vec<u8>> = Arc::new(
        (0..size as u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect(),
    );
    let d2 = data.clone();
    if tiny {
        set_sndbuf(&p, 4096);
    }
    let t = peer(p, move |s| {
        let mut got = vec![0u8; d2.len()];
        s.read_exact(&mut got).unwrap();
        assert!(got == *d2, "nbtls→peer stream differs");
        s.write_all(&d2).unwrap();
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    if tiny {
        set_sndbuf(&z.sock, 4096);
    }
    z.write_all(&data);
    let back = z.read_exact(data.len());
    assert!(back == *data, "peer→nbtls stream differs");
    t.join().unwrap();
}

#[test]
fn s5_bulk_tiny_buffers() {
    bulk(0, 1 << 20, true);
}

#[test]
fn s5_bulk_8mib() {
    bulk(0, 8 << 20, false);
}

/// S6/S9: one nbtls_write of 8 MiB reports progress in ≤ 64 KiB steps.
#[test]
fn s6_write_progress_is_bounded() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        let mut sink = vec![0u8; 8 << 20];
        s.read_exact(&mut sink).unwrap();
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    let data = vec![3u8; 8 << 20];
    let mut off = 0;
    while off < data.len() {
        let mut n = 0usize;
        let st =
            z.drive(|| unsafe { nbtls_write(z.s, data[off..].as_ptr(), data.len() - off, &mut n) });
        assert_eq!(st, NBTLS_OK);
        assert!((1..=64 << 10).contains(&n), "n={n}");
        off += n;
    }
    t.join().unwrap();
}

/// K1/K2/K3 (one-sided KTLS; L1 excludes both-sided).
#[test]
#[cfg(target_os = "freebsd")]
fn k_ktls_one_sided() {
    let (z, p) = established(NBTLS_F_KTLS);
    let t = peer(p, |s| s.write_all(b"k").unwrap());
    assert_eq!(z.handshake(), NBTLS_OK);
    assert_eq!(unsafe { nbtls_ktls(z.s) }, NBTLS_KTLS_TX | NBTLS_KTLS_RX);
    t.join().unwrap();
    let (z, p) = established(0);
    let t = peer(p, |s| s.write_all(b"k").unwrap());
    assert_eq!(z.handshake(), NBTLS_OK);
    assert_eq!(unsafe { nbtls_ktls(z.s) }, 0);
    t.join().unwrap();
    bulk(NBTLS_F_KTLS, 8 << 20, false);
    bulk(NBTLS_F_KTLS, 1 << 20, true);
}

/// S5: a KeyUpdate from the peer makes nbtls write while reading.
#[test]
fn s5_key_update_during_read() {
    let (z, p) = established(0);
    let t = peer(p, |s| {
        for i in 0..20u8 {
            assert_eq!(
                unsafe {
                    SSL_key_update(s.ssl().as_ptr(), 1 /* SSL_KEY_UPDATE_REQUESTED */)
                },
                1
            );
            s.write_all(&[i; 1000]).unwrap();
        }
        let mut b = [0u8; 5];
        s.read_exact(&mut b).unwrap();
        b
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    let got = z.read_exact(20 * 1000);
    for i in 0..20usize {
        assert!(got[i * 1000..(i + 1) * 1000].iter().all(|&b| b == i as u8));
    }
    z.write_all(b"after");
    assert_eq!(&t.join().unwrap(), b"after");
}

/// O6: data already decrypted inside OpenSSL is returned without the socket
/// being readable (try first, then wait).
#[test]
fn o6_buffered_plaintext_without_readiness() {
    let (z, p) = established(0);
    let t = peer(p, |s| s.write_all(&[0x42; 1000]).unwrap()); // one record
    assert_eq!(z.handshake(), NBTLS_OK);
    let mut b = [0u8; 10];
    let (st, n) = z.read_some(&mut b);
    assert_eq!((st, n), (NBTLS_OK, 10));
    t.join().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut queued: libc::c_int = 0;
    unsafe { libc::ioctl(z.fd(), libc::FIONREAD, &mut queued) };
    assert_eq!(queued, 0, "socket not empty: the setup does not test O6");
    let mut got = 10;
    while got < 1000 {
        let mut n = 0usize;
        let st = unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) }; // no waiting
        assert_eq!(
            st,
            NBTLS_OK,
            "buffered plaintext not returned: {}",
            status_name(st)
        );
        got += n;
    }
}

// ---------------------------------------------------------------- KeyUpdate / renegotiation

/// nbtls as client; the peer (userland OpenSSL server) runs `f` on its own thread.
fn nbtls_client(flags: u32, server_opts: Opts) -> (Nb, TcpStream, Opts) {
    let (zs, ps) = tcp_pair();
    zs.set_nonblocking(true).unwrap();
    let ssl = Ssl::new(&client_ctx(server_opts)).unwrap();
    let s = unsafe {
        nbtls_new(
            ssl.as_ptr().cast(),
            zs.as_raw_fd(),
            NBTLS_ROLE_CLIENT,
            flags,
        )
    };
    assert!(!s.is_null());
    (
        Nb {
            s,
            ssl,
            sock: zs,
            waiter: RefCell::new(Waiter::from_env()),
        },
        ps,
        server_opts,
    )
}

fn peer_server<R: Send + 'static>(
    sock: TcpStream,
    o: Opts,
    f: impl FnOnce(&mut SslStream<TcpStream>) -> R + Send + 'static,
) -> JoinHandle<R> {
    std::thread::spawn(move || {
        let ssl = Ssl::new(&server_ctx(o)).unwrap();
        let mut s = SslStream::new(ssl, sock).unwrap();
        s.accept().expect("peer handshake");
        f(&mut s)
    })
}

/// Peer sends a KeyUpdate before each of `rounds` messages; nbtls echoes them
/// back inverted. Returns nbtls's status on failure (the peer never hangs: its
/// socket has a read timeout).
fn key_update_exchange(
    nbtls_server_role: bool,
    flags: u32,
    kind: libc::c_int,
    rounds: usize,
) -> Result<(), (i32, String)> {
    let peer_fn = move |s: &mut SslStream<TcpStream>| -> Result<(), String> {
        s.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for i in 0..rounds {
            if unsafe { SSL_key_update(s.ssl().as_ptr(), kind) } != 1 {
                return Err("SSL_key_update".into());
            }
            s.write_all(&vec![i as u8; 3000])
                .map_err(|e| format!("peer write {i}: {e}"))?;
            let mut back = vec![0u8; 3000];
            s.read_exact(&mut back)
                .map_err(|e| format!("peer read {i}: {e}"))?;
            if back.iter().any(|&b| b != !(i as u8)) {
                return Err(format!("corrupted echo in round {i}"));
            }
        }
        Ok(())
    };
    let (z, t) = if nbtls_server_role {
        let (z, p) = established(flags);
        let t = peer(p, peer_fn);
        (z, t)
    } else {
        let (z, p, o) = nbtls_client(flags, Opts::default());
        let t = peer_server(p, o, peer_fn);
        (z, t)
    };
    // the peer may send its KeyUpdate right after its own handshake, i.e.
    // while nbtls_handshake is still running (it then fails there under K4)
    let hs = z.handshake();
    if hs != NBTLS_OK {
        let err = (hs, format!("handshake: {}", z.last_error()));
        let _ = z.sock.shutdown(std::net::Shutdown::Both);
        let _ = t.join();
        return Err(err);
    }
    for i in 0..rounds {
        let mut got = vec![0u8; 3000];
        let mut have = 0;
        while have < got.len() {
            let (st, n) = z.read_some(&mut got[have..]);
            if st != NBTLS_OK {
                let err = (st, z.last_error());
                let _ = z.sock.shutdown(std::net::Shutdown::Both);
                let _ = t.join();
                return Err(err);
            }
            have += n;
        }
        assert!(
            got.iter().all(|&b| b == i as u8),
            "nbtls read corrupted data in round {i}"
        );
        z.write_all(&vec![!(i as u8); 3000]);
    }
    t.join()
        .unwrap()
        .map_err(|e| (NBTLS_OK, format!("peer: {e}")))
}

/// S5: TLS 1.3 KeyUpdate (both kinds), nbtls as server and as client, no KTLS.
#[test]
fn s5_key_update_matrix_userland() {
    for server in [true, false] {
        for kind in [SSL_KEY_UPDATE_NOT_REQUESTED, SSL_KEY_UPDATE_REQUESTED] {
            if let Err((st, e)) = key_update_exchange(server, 0, kind, 20) {
                panic!("nbtls_server={server} kind={kind}: {} {e}", status_name(st));
            }
        }
    }
}

/// K4 (pinned environment limit): with NBTLS_F_KTLS, FreeBSD KTLS cannot rekey
/// (ktls(4)), so a TLS 1.3 KeyUpdate from the peer ends the session with
/// NBTLS_ERROR — promptly, without hanging. Observed surfaces: OpenSSL "no
/// suitable record layer" (rekey refused) or EBADMSG from the kernel (the
/// next record, under the new key, fails to decrypt with the old one).
#[test]
#[cfg(target_os = "freebsd")]
fn k4_key_update_with_ktls_is_fatal_not_hanging() {
    for server in [true, false] {
        for kind in [SSL_KEY_UPDATE_NOT_REQUESTED, SSL_KEY_UPDATE_REQUESTED] {
            let t0 = std::time::Instant::now();
            match key_update_exchange(server, NBTLS_F_KTLS, kind, 5) {
                Ok(()) => panic!("nbtls_server={server} kind={kind}: KeyUpdate worked with KTLS — K4 no longer holds, revisit"),
                Err((st, e)) => {
                    eprintln!("K4 nbtls_server={server} kind={kind}: {} '{e}' after {:?}", status_name(st), t0.elapsed());
                    assert_eq!(st, NBTLS_ERROR, "{e}");
                    let ebadmsg = format!("errno {}", libc::EBADMSG);
                    assert!(e.contains("no suitable record layer") || e.contains(&ebadmsg), "{e}");
                    assert!(t0.elapsed() < Duration::from_secs(10), "took too long");
                }
            }
        }
    }
}

/// Observation: TLS 1.2 server-initiated renegotiation towards nbtls (client).
#[test]
fn tls12_renegotiation_observe() {
    for flags in [0, NBTLS_F_KTLS] {
        let o = Opts {
            tls12: true,
            ..Default::default()
        };
        let (z, p, _) = nbtls_client(flags, o);
        let t = peer_server(p, o, |s| {
            s.get_ref()
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let r = unsafe { SSL_renegotiate(s.ssl().as_ptr()) };
            let h = unsafe { openssl_sys::SSL_do_handshake(s.ssl().as_ptr()) };
            let w = s.write_all(b"after-reneg");
            let mut b = [0u8; 4];
            let rd = s.read_exact(&mut b).map(|_| b);
            format!("peer: renegotiate={r} do_handshake={h} write={w:?} read={rd:?}")
        });
        assert_eq!(z.handshake(), NBTLS_OK);
        let ktls_before = unsafe { nbtls_ktls(z.s) };
        let mut buf = [0u8; 64];
        let (st, n) = z.read_some(&mut buf);
        let first = format!(
            "{} {:?}",
            status_name(st),
            if st == NBTLS_OK {
                String::from_utf8_lossy(&buf[..n]).into_owned()
            } else {
                z.last_error()
            }
        );
        if st == NBTLS_OK {
            z.write_all(b"ack!");
        } else {
            let _ = z.sock.shutdown(std::net::Shutdown::Both);
        }
        let peer = t.join().unwrap();
        eprintln!("TLS1.2 reneg, flags={flags} (ktls bits before={ktls_before}): nbtls read → {first}; {peer}");
    }
}

/// nbtls (server or client role) against a userland peer with `peer_opts`; the
/// peer runs `f`. Returns nbtls session and the peer's join handle.
#[cfg(target_os = "freebsd")]
fn connect_pair<R: Send + 'static>(
    nbtls_server_role: bool,
    flags: u32,
    peer_opts: Opts,
    f: impl FnOnce(&mut SslStream<TcpStream>) -> R + Send + 'static,
) -> (Nb, JoinHandle<R>) {
    if nbtls_server_role {
        let (zs, ps) = tcp_pair();
        zs.set_nonblocking(true).unwrap();
        let ssl = Ssl::new(&server_ctx(peer_opts)).unwrap();
        let s = unsafe {
            nbtls_new(
                ssl.as_ptr().cast(),
                zs.as_raw_fd(),
                NBTLS_ROLE_SERVER,
                flags,
            )
        };
        assert!(!s.is_null());
        let z = Nb {
            s,
            ssl,
            sock: zs,
            waiter: RefCell::new(Waiter::from_env()),
        };
        let t = std::thread::spawn(move || {
            let mut st = SslStream::new(Ssl::new(&client_ctx(peer_opts)).unwrap(), ps).unwrap();
            st.connect().expect("peer handshake");
            f(&mut st)
        });
        (z, t)
    } else {
        let (z, ps, o) = nbtls_client(flags, peer_opts);
        let t = peer_server(ps, o, f);
        (z, t)
    }
}

/// K6 with real OpenSSL, nbtls as server and as client, NBTLS_F_KTLS_TLS12:
/// - TLS 1.3 peer: no KTLS, and KeyUpdates (both kinds) keep working
/// - TLS 1.2 peer: KTLS tx+rx, 8 MiB each way byte-exact
/// - TLS 1.2 renegotiation: refused (NO_RENEGOTIATION), data still read
#[test]
#[cfg(target_os = "freebsd")]
fn k6_ktls_only_for_tls12() {
    for server in [true, false] {
        // TLS 1.3: userland, KeyUpdate-safe
        for kind in [SSL_KEY_UPDATE_NOT_REQUESTED, SSL_KEY_UPDATE_REQUESTED] {
            let (z, t) = connect_pair(
                server,
                NBTLS_F_KTLS_TLS12,
                Opts::default(),
                move |s| -> Result<(), String> {
                    s.get_ref()
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    for i in 0..10u8 {
                        if unsafe { SSL_key_update(s.ssl().as_ptr(), kind) } != 1 {
                            return Err("SSL_key_update".into());
                        }
                        s.write_all(&[i; 2000]).map_err(|e| e.to_string())?;
                        let mut b = [0u8; 2000];
                        s.read_exact(&mut b).map_err(|e| e.to_string())?;
                        if b.iter().any(|&x| x != !i) {
                            return Err("corrupted echo".into());
                        }
                    }
                    Ok(())
                },
            );
            assert_eq!(z.handshake(), NBTLS_OK);
            assert_eq!(
                unsafe { nbtls_ktls(z.s) },
                0,
                "server={server}: TLS 1.3 got KTLS"
            );
            for i in 0..10u8 {
                let got = z.read_exact(2000);
                assert!(
                    got.iter().all(|&x| x == i),
                    "server={server} kind={kind}: round {i}"
                );
                z.write_all(&[!i; 2000]);
            }
            t.join()
                .unwrap()
                .unwrap_or_else(|e| panic!("server={server} kind={kind}: peer: {e}"));
        }
        // TLS 1.2: kernel TLS both ways, bulk
        let o = Opts {
            tls12: true,
            ..Default::default()
        };
        let data: Arc<Vec<u8>> = Arc::new(
            (0..(8u32 << 20))
                .map(|i| (i.wrapping_mul(2654435761) >> 9) as u8)
                .collect(),
        );
        let d2 = data.clone();
        let (z, t) = connect_pair(server, NBTLS_F_KTLS_TLS12, o, move |s| {
            let mut got = vec![0u8; d2.len()];
            s.read_exact(&mut got).unwrap();
            assert!(got == *d2, "nbtls→peer differs");
            s.write_all(&d2).unwrap();
        });
        assert_eq!(z.handshake(), NBTLS_OK);
        assert_eq!(
            unsafe { nbtls_ktls(z.s) },
            NBTLS_KTLS_TX | NBTLS_KTLS_RX,
            "server={server}: TLS 1.2 without KTLS"
        );
        z.write_all(&data);
        assert!(
            z.read_exact(data.len()) == *data,
            "server={server}: peer→nbtls differs"
        );
        t.join().unwrap();
    }
    // TLS 1.2 renegotiation requested by the peer server: refused, data flows
    let o = Opts {
        tls12: true,
        ..Default::default()
    };
    let (z, t) = connect_pair(false, NBTLS_F_KTLS_TLS12, o, |s| {
        s.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        unsafe {
            SSL_renegotiate(s.ssl().as_ptr());
            openssl_sys::SSL_do_handshake(s.ssl().as_ptr());
        }
        s.write_all(b"after-reneg").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).map(|_| b).map_err(|e| e.to_string())
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    assert_eq!(z.read_exact(11), b"after-reneg");
    z.write_all(b"ack!");
    let _ = z.sock.shutdown(std::net::Shutdown::Both);
    let peer = t.join().unwrap();
    eprintln!("K6 renegotiation: nbtls kept reading; peer after refusal: {peer:?}");
}

// ---------------------------------------------------------------- S8 observation matrix

#[derive(Clone, Copy, Debug, PartialEq)]
enum PeerEnd {
    Alive,
    CloseNotify,
    CloseNotifyClosed,
    Fin,
    Rst,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Prior {
    Nothing,
    ReadToEnd,
    Write,
}

fn peer_end(s: &mut SslStream<TcpStream>, end: PeerEnd) {
    s.get_ref()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let wait_close_notify = |s: &mut SslStream<TcpStream>| {
        let mut b = [0u8; 64];
        while let Ok(n) = s.read(&mut b) {
            if n == 0 {
                break;
            }
        }
    };
    match end {
        PeerEnd::Alive => wait_close_notify(s),
        PeerEnd::CloseNotify => {
            let _ = s.shutdown();
            wait_close_notify(s);
        }
        PeerEnd::CloseNotifyClosed => {
            let _ = s.shutdown();
            drop(std::mem::replace(s.get_mut(), tcp_pair().0));
        }
        PeerEnd::Fin => drop(std::mem::replace(s.get_mut(), tcp_pair().0)),
        PeerEnd::Rst => {
            let l = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            unsafe {
                libc::setsockopt(
                    s.get_ref().as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&l as *const libc::linger).cast(),
                    std::mem::size_of::<libc::linger>() as u32,
                )
            };
            drop(std::mem::replace(s.get_mut(), tcp_pair().0));
        }
    }
}

fn short_reason(e: &str) -> String {
    e.rsplit("::").next().unwrap_or(e).to_string()
}

/// One run: returns "prior-result | shutdown -> X (reason) | again -> Y".
fn s8_case(client: bool, tls12: bool, flags: u32, end: PeerEnd, prior: Prior) -> String {
    let o = Opts {
        tls12,
        ..Default::default()
    };
    // the peer ends only after nbtls's handshake is done: a TLS 1.3 client is
    // done before the server has read its Finished, and an RST then would
    // discard that Finished (a handshake race, not what this matrix observes)
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (z, t) = if client {
        let (z, p, so) = nbtls_client(flags, o);
        (
            z,
            peer_server(p, so, move |s| {
                let _ = wait.recv();
                peer_end(s, end)
            }),
        )
    } else {
        let (z, p) = nbtls_server(flags, o);
        let t = std::thread::spawn(move || {
            let ssl = Ssl::new(&client_ctx(o)).unwrap();
            let mut s = SslStream::new(ssl, p).unwrap();
            s.connect().expect("peer handshake");
            let _ = wait.recv();
            peer_end(&mut s, end)
        });
        (z, t)
    };
    let hs = z.handshake();
    assert_eq!(
        hs,
        NBTLS_OK,
        "handshake: {} {}",
        status_name(hs),
        z.last_error()
    );
    go.send(()).unwrap();
    let alive = matches!(end, PeerEnd::Alive | PeerEnd::CloseNotify);
    let mut t = Some(t);
    if !alive {
        t.take().unwrap().join().unwrap();
        std::thread::sleep(Duration::from_millis(30));
    } else if end == PeerEnd::CloseNotify {
        std::thread::sleep(Duration::from_millis(30)); // let the close_notify arrive
    }
    let mut out = String::new();
    match prior {
        Prior::Nothing => out.push('-'),
        Prior::ReadToEnd => {
            let mut b = [0u8; 64];
            let st = loop {
                let (st, _) = z.read_some(&mut b);
                if st != NBTLS_OK {
                    break st;
                }
            };
            out.push_str(&format!("read {}", status_name(st)));
        }
        Prior::Write => {
            let mut n = 0usize;
            let st = z.drive(|| unsafe { nbtls_write(z.s, b"0123456789".as_ptr(), 10, &mut n) });
            out.push_str(&format!("write {}", status_name(st)));
        }
    }
    let sd1 = z.drive(|| unsafe { nbtls_shutdown(z.s) });
    let why = if sd1 == NBTLS_OK {
        String::new()
    } else {
        format!(" ({})", short_reason(&z.last_error()))
    };
    let sd2 = unsafe { nbtls_shutdown(z.s) };
    out.push_str(&format!(
        " | shutdown {}{why} | again {}",
        status_name(sd1),
        status_name(sd2)
    ));
    if let Some(t) = t {
        t.join().unwrap();
    }
    out
}

/// S8: nbtls_shutdown in every combination of role, version, KTLS mode, peer
/// end and prior call (S8_REPS times each, default 2; S8_VERBOSE=1 prints the
/// table). Whatever the timing and OS: the result is OK twice or TRUNCATED
/// twice, never ERROR; after a TRUNCATED read/write it is TRUNCATED; after EOF
/// (close_notify received, peer still there) it is OK.
#[test]
fn s8_shutdown_matrix() {
    let reps: usize = std::env::var("S8_REPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let verbose = std::env::var("S8_VERBOSE").is_ok();
    for client in [false, true] {
        for (tls12, flags) in [(false, 0), (true, 0), (true, NBTLS_F_KTLS_TLS12)] {
            for end in [
                PeerEnd::Alive,
                PeerEnd::CloseNotify,
                PeerEnd::CloseNotifyClosed,
                PeerEnd::Fin,
                PeerEnd::Rst,
            ] {
                for prior in [Prior::Nothing, Prior::ReadToEnd, Prior::Write] {
                    if end == PeerEnd::Alive && prior == Prior::ReadToEnd {
                        continue; // would wait forever
                    }
                    let mut seen: Vec<(String, usize)> = Vec::new();
                    for _ in 0..reps {
                        let r = s8_case(client, tls12, flags, end, prior);
                        let ctx = format!(
                            "client={client} tls12={tls12} flags={flags} {end:?} {prior:?}: {r}"
                        );
                        let (pre, rest) = r.split_once(" | shutdown ").unwrap();
                        let ok = rest.starts_with("OK") && rest.ends_with("again OK");
                        let trunc =
                            rest.starts_with("TRUNCATED") && rest.ends_with("again TRUNCATED");
                        assert!(
                            ok || trunc,
                            "S8: final status must be OK or TRUNCATED, and sticky: {ctx}"
                        );
                        if pre.ends_with("TRUNCATED") {
                            assert!(
                                trunc,
                                "S8: after a TRUNCATED read/write, shutdown is TRUNCATED: {ctx}"
                            );
                        }
                        if pre == "read EOF" && end == PeerEnd::CloseNotify {
                            assert!(
                                ok,
                                "S8: after EOF with the peer still there, shutdown is OK: {ctx}"
                            );
                        }
                        match seen.iter_mut().find(|(k, _)| *k == r) {
                            Some((_, c)) => *c += 1,
                            None => seen.push((r, 1)),
                        }
                    }
                    let tag = if seen.len() > 1 { "VARIES" } else { "      " };
                    let lbl = format!(
                        "{} {} {:<9} {:<17} {:<9}",
                        if client { "client" } else { "server" },
                        if tls12 { "1.2" } else { "1.3" },
                        if flags != 0 { "ktls12" } else { "-" },
                        format!("{end:?}"),
                        format!("{prior:?}")
                    );
                    if verbose {
                        for (r, c) in &seen {
                            eprintln!("S8 {tag} {lbl} {c}/{reps}  {r}");
                        }
                    }
                }
            }
        }
    }
}

/// S8 edge: the peer half-closes TCP (SHUT_WR, no close_notify) but keeps
/// reading, so it could still receive. It never needs a close_notify from
/// nbtls: on the FIN, OpenSSL already sent it a fatal alert (decode_error),
/// after which TLS allows no close_notify. SSL_OP_IGNORE_UNEXPECTED_EOF set by
/// the caller changes nothing (nbtls_new clears it), so the read is TRUNCATED
/// and shutdown is TRUNCATED without I/O.
#[test]
fn s8_half_close_peer_gets_alert() {
    for client in [false, true] {
        for tls12 in [false, true] {
            for ignore_eof in [false, true] {
                let o = Opts {
                    tls12,
                    ignore_unexpected_eof: ignore_eof,
                    ..Default::default()
                };
                let po = Opts {
                    tls12,
                    ..Default::default()
                };
                let half = |s: &mut SslStream<TcpStream>| -> String {
                    s.get_ref().shutdown(std::net::Shutdown::Write).unwrap();
                    s.get_ref()
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut b = [0u8; 64];
                    match s.read(&mut b) {
                        Ok(0) => "peer got close_notify".into(),
                        Ok(n) => format!("peer got {n} bytes"),
                        Err(e) => format!("peer got nothing ({e})"),
                    }
                };
                let (z, t) = if client {
                    let (z, p, _) = nbtls_client(0, o);
                    (z, peer_server(p, po, half))
                } else {
                    let (z, p) = nbtls_server(0, o);
                    let t = std::thread::spawn(move || {
                        let ssl = Ssl::new(&client_ctx(po)).unwrap();
                        let mut s = SslStream::new(ssl, p).unwrap();
                        s.connect().expect("peer handshake");
                        half(&mut s)
                    });
                    (z, t)
                };
                assert_eq!(z.handshake(), NBTLS_OK);
                let mut b = [0u8; 64];
                let rd = loop {
                    let (st, _) = z.read_some(&mut b);
                    if st != NBTLS_OK {
                        break st;
                    }
                };
                let sd = z.drive(|| unsafe { nbtls_shutdown(z.s) });
                let why = if sd == NBTLS_OK {
                    String::new()
                } else {
                    format!(" ({})", short_reason(&z.last_error()))
                };
                let peer_saw = t.join().unwrap();
                let ctx = format!("client={client} tls12={tls12} ignore_eof={ignore_eof}: read {} | shutdown {}{why} | {peer_saw}", status_name(rd), status_name(sd));
                assert_eq!(rd, NBTLS_TRUNCATED, "{ctx}");
                assert_eq!(sd, NBTLS_TRUNCATED, "S8: {ctx}");
                assert!(
                    peer_saw.contains("alert"),
                    "the peer should have been told by a fatal alert: {ctx}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------- interleaving on one thread

/// O3/S5 with full-duplex use on one thread (what tokio-style callers do):
/// while a nbtls_write is pending (WANT_WRITE: the peer is not reading), the
/// caller reads; then it retries the pending write and finishes. Variants:
/// peer KeyUpdate (requested: OpenSSL must answer with its own while an
/// application record is stuck in its write buffer) and TLS 1.2 / KTLS.
/// The peer receives the exact byte stream; every status is a legal one.
fn read_while_write_pending(tls12: bool, flags: u32, key_update: Option<libc::c_int>) {
    const TOTAL: usize = 2 << 20;
    let o = Opts {
        tls12,
        ..Default::default()
    };
    let (z, p) = nbtls_server(flags, o);
    let data: Arc<Vec<u8>> = Arc::new(
        (0..TOTAL as u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
            .collect(),
    );
    let d2 = data.clone();
    let go = Arc::new(AtomicBool::new(false));
    let go2 = go.clone();
    let t = std::thread::spawn(move || {
        let ssl = Ssl::new(&client_ctx(o)).unwrap();
        let mut s = SslStream::new(ssl, p).unwrap();
        s.connect().expect("peer handshake");
        if let Some(kind) = key_update {
            assert_eq!(unsafe { SSL_key_update(s.ssl().as_ptr(), kind) }, 1);
        }
        s.write_all(b"hello").unwrap();
        // do not read until nbtls has read "hello" (or 3 s passed: then nbtls's
        // read needed the socket to drain, which is legal but recorded)
        let t0 = std::time::Instant::now();
        while !go2.load(Ordering::SeqCst) && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let waited = !go2.load(Ordering::SeqCst);
        let mut got = vec![0u8; d2.len()];
        s.read_exact(&mut got).unwrap();
        (got == *d2, waited)
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    set_sndbuf(&z.sock, 8192);
    // 1. write until a write is pending
    let mut off = 0usize;
    let pending_len = loop {
        let len = (TOTAL - off).min(64 << 10);
        let mut n = 0usize;
        match unsafe { nbtls_write(z.s, data[off..].as_ptr(), len, &mut n) } {
            NBTLS_OK => off += n,
            NBTLS_WANT_WRITE | NBTLS_WANT_READ => break len,
            other => panic!("write: {} {}", status_name(other), z.last_error()),
        }
        assert!(off < TOTAL, "never blocked");
    };
    // 2. read while that write is pending
    let mut b = [0u8; 5];
    let mut got = 0;
    let mut statuses = Vec::new();
    while got < 5 {
        let mut n = 0usize;
        let st = z.drive(|| {
            let st = unsafe { nbtls_read(z.s, b[got..].as_mut_ptr(), 5 - got, &mut n) };
            statuses.push(st);
            st
        });
        assert_eq!(
            st,
            NBTLS_OK,
            "read while write pending: {} {}",
            status_name(st),
            z.last_error()
        );
        got += n;
    }
    assert_eq!(&b, b"hello");
    go.store(true, Ordering::SeqCst);
    // 3. a different length is refused while the write is pending (O3) ...
    let mut n = 0usize;
    assert_eq!(
        unsafe { nbtls_write(z.s, data[off..].as_ptr(), pending_len - 1, &mut n) },
        NBTLS_MISUSE
    );
    // ... the same call completes, and the rest follows
    while off < TOTAL {
        let len = (TOTAL - off).min(64 << 10);
        let st = z.drive(|| unsafe { nbtls_write(z.s, data[off..].as_ptr(), len, &mut n) });
        assert_eq!(
            st,
            NBTLS_OK,
            "write: {} {}",
            status_name(st),
            z.last_error()
        );
        off += n;
    }
    let (exact, waited) = t.join().unwrap();
    assert!(exact, "peer did not receive the exact byte stream");
    let names: Vec<&str> = statuses.iter().map(|&s| status_name(s)).collect();
    eprintln!("read-while-write-pending tls12={tls12} flags={flags} key_update={key_update:?}: read statuses {names:?}, peer had to drain first: {waited}, ktls={}", unsafe { nbtls_ktls(z.s) });
}

#[test]
fn o3_read_while_write_pending_tls13() {
    read_while_write_pending(false, 0, None);
}

#[test]
fn o3_read_while_write_pending_key_update_not_requested() {
    read_while_write_pending(false, 0, Some(0));
}

#[test]
fn o3_read_while_write_pending_key_update_requested() {
    read_while_write_pending(false, 0, Some(1));
}

#[test]
fn o3_read_while_write_pending_tls12() {
    read_while_write_pending(true, 0, None);
}

#[test]
fn o3_read_while_write_pending_tls12_ktls() {
    read_while_write_pending(true, NBTLS_F_KTLS_TLS12, None);
}

// ---------------------------------------------------------------- O2: two threads on one session

#[derive(Clone, Copy)]
struct SendPtr(*mut nbtls_session);
unsafe impl Send for SendPtr {}

/// O2: a reader thread and a writer thread call into the same session at the
/// same time (a common C pattern), while the peer keeps requesting KeyUpdates
/// (reading then changes the write keys). Before the O2 check this broke the
/// connection in 6/6 runs (bad length / peer saw bad records) and a control run
/// from one thread passed 6/6. Now overlapping calls are refused with MISUSE
/// (no I/O); these callers retry, so all traffic must arrive intact.
#[test]
fn o2_concurrent_calls_are_refused() {
    const TOTAL: usize = 8 << 20;
    let (z, p) = established(0);
    let peer_state = Arc::new(std::sync::Mutex::new(String::from("started")));
    let ps2 = peer_state.clone();
    let t = peer(p, move |s| {
        // echo everything back, requesting a KeyUpdate every 8 records
        let mut b = vec![0u8; 16384];
        let mut n_total = 0usize;
        let mut i = 0u64;
        while n_total < TOTAL {
            match s.read(&mut b) {
                Ok(0) => {
                    *ps2.lock().unwrap() = format!("EOF after {n_total}");
                    break;
                }
                Err(e) => {
                    *ps2.lock().unwrap() = format!("read error after {n_total}: {e}");
                    break;
                }
                Ok(n) => {
                    *ps2.lock().unwrap() = format!("echoing, {n_total} done");
                    i += 1;
                    if i.is_multiple_of(8) {
                        unsafe { SSL_key_update(s.ssl().as_ptr(), 1) };
                    }
                    if let Err(e) = s.write_all(&b[..n]) {
                        *ps2.lock().unwrap() = format!("write error after {n_total}: {e}");
                        break;
                    }
                    n_total += n;
                }
            }
        }
        // wait for nbtls's close_notify before closing: closing with unread
        // data (nbtls's KeyUpdate answers) would send an RST, and the RST makes
        // the kernel drop echo data nbtls has not read yet
        let mut rest = [0u8; 256];
        while let Ok(n) = s.read(&mut rest) {
            if n == 0 {
                break;
            }
        }
        n_total
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    let sp = SendPtr(z.s);
    let fd = z.fd();
    let pattern = |k: usize| ((k as u32).wrapping_mul(2654435761) >> 11) as u8;
    type Log =
        Arc<std::sync::Mutex<Vec<(std::time::Instant, &'static str, usize, &'static str, usize)>>>;
    let log: Log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let dump = |log: &Log| {
        let mut v = log.lock().unwrap().clone();
        v.sort_by_key(|e| e.0);
        let t0 = v
            .first()
            .map(|e| e.0)
            .unwrap_or_else(std::time::Instant::now);
        let tail: Vec<String> = v
            .iter()
            .rev()
            .take(24)
            .rev()
            .map(|(t, w, len, st, n)| {
                format!("{:>8}us {w} len={len} -> {st} n={n}", (*t - t0).as_micros())
            })
            .collect();
        tail.join("\n  ")
    };
    // a call that may be refused because the other thread is inside nbtls
    fn call(
        w: &mut Waiter,
        fd: i32,
        refused: &mut usize,
        mut f: impl FnMut() -> libc::c_int,
    ) -> libc::c_int {
        loop {
            let st = drive_with(w, fd, Duration::from_secs(10), &mut f);
            if st != NBTLS_MISUSE {
                return st;
            }
            *refused += 1;
            std::thread::yield_now();
        }
    }
    let wlog = log.clone();
    let writer = std::thread::spawn(move || {
        let sp = sp;
        let log = wlog;
        let data: Vec<u8> = (0..TOTAL).map(pattern).collect();
        let mut w = Waiter::from_env();
        let (mut off, mut refused) = (0usize, 0usize);
        while off < TOTAL {
            let len = (TOTAL - off).min(16 << 10);
            let mut n = 0usize;
            let st = call(&mut w, fd, &mut refused, || {
                let st = unsafe { nbtls_write(sp.0, data[off..].as_ptr(), len, &mut n) };
                if st != NBTLS_MISUSE {
                    log.lock().unwrap().push((
                        std::time::Instant::now(),
                        "W",
                        len,
                        status_name(st),
                        if st == NBTLS_OK { n } else { 0 },
                    ));
                }
                st
            });
            if st != NBTLS_OK {
                return Err(format!("write at {off}: {}", status_name(st)));
            }
            off += n;
        }
        Ok(refused)
    });
    let mut w = Waiter::from_env();
    let (mut got, mut refused) = (0usize, 0usize);
    let mut b = vec![0u8; 16384];
    while got < TOTAL {
        let mut n = 0usize;
        let st = call(&mut w, fd, &mut refused, || {
            let st = unsafe { nbtls_read(sp.0, b.as_mut_ptr(), b.len(), &mut n) };
            if st != NBTLS_MISUSE {
                log.lock().unwrap().push((
                    std::time::Instant::now(),
                    "R",
                    b.len(),
                    status_name(st),
                    if st == NBTLS_OK { n } else { 0 },
                ));
            }
            st
        });
        if st != NBTLS_OK {
            std::thread::sleep(Duration::from_millis(200));
            let werr = writer.join().unwrap().err().unwrap_or_default();
            panic!(
                "read at {got}: {} {}; writer: {werr}; peer: {}\n  {}",
                status_name(st),
                z.last_error(),
                peer_state.lock().unwrap(),
                dump(&log)
            );
        }
        assert!(
            b[..n]
                .iter()
                .enumerate()
                .all(|(i, &x)| x == pattern(got + i)),
            "echo corrupt near {got}"
        );
        got += n;
    }
    let w_refused = match writer.join().unwrap() {
        Ok(r) => r,
        Err(e) => panic!("{e}: {}\n  {}", z.last_error(), dump(&log)),
    };
    assert_eq!(z.drive(|| unsafe { nbtls_shutdown(z.s) }), NBTLS_OK);
    assert_eq!(t.join().unwrap(), TOTAL);
    eprintln!("O2: {TOTAL} bytes echoed intact under KeyUpdates; overlapping calls refused: reader {refused}, writer {w_refused}");
}

/// W1: a nbtls_write blocked (WANT_WRITE) with its record not yet out, then two
/// peer KeyUpdates (update_requested) arrive and nbtls reads. OpenSSL defers the
/// answer to the first; at the second it answers from inside SSL_read, which with
/// its own write still pending is a fatal "bad length" (rec_layer_s3.c
/// ssl3_write_bytes; A15). nbtls must read the data, then finish the write,
/// and the peer must get every byte.
#[test]
fn w1_keyupdate_while_write_pending() {
    const LEN: usize = 16384;
    let (z, p) = established(0);
    let go = Arc::new(AtomicBool::new(false));
    let go2 = go.clone();
    let t = peer(p, move |s| {
        while !go2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // two requests: OpenSSL defers the answer to the first until a write
        // with nothing pending; the second then makes it answer from SSL_read
        for m in [b"x", b"y"] {
            assert_eq!(unsafe { SSL_key_update(s.ssl().as_ptr(), 1) }, 1);
            s.write_all(m).unwrap(); // flushes the KeyUpdate too
        }
        let mut b = vec![0u8; 65536];
        let mut total = 0usize;
        loop {
            match s.read(&mut b) {
                Ok(0) => break Ok(total),
                Ok(n) => total += n,
                Err(e) => break Err(format!("peer: error after {total}: {e}")),
            }
        }
    });
    assert_eq!(z.handshake(), NBTLS_OK);
    set_sndbuf(&z.sock, 8192);
    let data = vec![7u8; LEN];
    let (mut n, mut wrote) = (0usize, 0usize);
    loop {
        match unsafe { nbtls_write(z.s, data.as_ptr(), LEN, &mut n) } {
            NBTLS_OK => wrote += n,
            NBTLS_WANT_WRITE => break,
            o => panic!("write before block: {} {}", status_name(o), z.last_error()),
        }
        assert!(wrote < 4 << 20, "never blocked");
    }
    go.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(50)); // KeyUpdate + "x" are in our socket now
    let mut got = Vec::new();
    while got.len() < 2 {
        let mut b = [0u8; 16];
        let st = z.drive(|| unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) });
        assert_eq!(
            st,
            NBTLS_OK,
            "read after KeyUpdate: {} {}",
            status_name(st),
            z.last_error()
        );
        got.extend_from_slice(&b[..n]);
    }
    assert_eq!(got, b"xy");
    let st = z.drive(|| unsafe { nbtls_write(z.s, data.as_ptr(), LEN, &mut n) });
    assert_eq!(
        st,
        NBTLS_OK,
        "write retry: {} {}",
        status_name(st),
        z.last_error()
    );
    wrote += n;
    assert_eq!(
        z.drive(|| unsafe { nbtls_shutdown(z.s) }),
        NBTLS_OK,
        "{}",
        z.last_error()
    );
    drop(z);
    assert_eq!(t.join().unwrap(), Ok(wrote));
}

/// Probe: one thread, a write pending (WANT_WRITE), and the peer's KeyUpdate
/// (requested) arriving *after* the write blocked; then nbtls reads. Variants:
/// how much the pending write offers. Observation only.
#[test]
#[ignore = "observation; run explicitly"]
fn ku_while_write_pending_probe() {
    for &len in &[1usize, 100, 16384, 16385, 65536] {
        for _ in 0..5 {
            let (z, p) = established(0);
            let go = Arc::new(AtomicBool::new(false));
            let go2 = go.clone();
            let t = peer(p, move |s| {
                while !go2.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(unsafe { SSL_key_update(s.ssl().as_ptr(), 1) }, 1);
                s.write_all(b"x").unwrap(); // flushes the KeyUpdate too
                                            // then drain until close_notify / error
                let mut b = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    match s.read(&mut b) {
                        Ok(0) => break format!("peer: EOF after {total}"),
                        Ok(n) => total += n,
                        Err(e) => break format!("peer: error after {total}: {e}"),
                    }
                }
            });
            assert_eq!(z.handshake(), NBTLS_OK);
            set_sndbuf(&z.sock, 8192);
            let data = vec![7u8; len];
            let mut n = 0usize;
            let mut wrote = 0usize;
            loop {
                match unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) } {
                    NBTLS_OK => wrote += n,
                    NBTLS_WANT_WRITE => break,
                    o => panic!("{}", status_name(o)),
                }
                assert!(wrote < 4 << 20, "never blocked (buffers not bounded?)");
            }
            go.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50)); // KeyUpdate + "x" are in our socket now
            let mut b = [0u8; 16];
            let mut seq = Vec::new();
            let rd = loop {
                let st = unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) };
                seq.push(status_name(st));
                if st != NBTLS_WANT_WRITE && st != NBTLS_WANT_EITHER {
                    break st;
                }
                // retry the pending write once, as a duplex event loop would, then read again
                let w = unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) };
                seq.push(if w == NBTLS_OK { "w:OK" } else { "w:other" });
                if seq.len() > 50 {
                    break st;
                }
            };
            let detail = if rd == NBTLS_OK || rd == NBTLS_WANT_READ {
                String::new()
            } else {
                z.last_error()
            };
            // let the peer finish
            let mut sent_rest = NBTLS_OK;
            if rd == NBTLS_OK || rd == NBTLS_WANT_READ {
                sent_rest = z.drive(|| unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) });
                let _ = z.drive(|| unsafe { nbtls_shutdown(z.s) });
            }
            drop(z);
            let peer_saw = t.join().unwrap();
            eprintln!("KU len={len:<6} wrote_before_block={wrote:<7} read seq {seq:?} {detail} | retry {} | {peer_saw}", status_name(sent_rest));
        }
    }
}

/// Probe 2: like ku_while_write_pending_probe, but the peer does not drain
/// while nbtls alternates read and write-retry (a duplex loop under a full
/// send buffer, after a peer KeyUpdate). Observation only.
#[test]
#[ignore = "observation; run explicitly"]
fn ku_duplex_full_buffer_probe() {
    for &len in &[100usize, 16384, 65536] {
        for _ in 0..5 {
            let (z, p) = established(0);
            let go = Arc::new(std::sync::atomic::AtomicU8::new(0));
            let go2 = go.clone();
            let t = peer(p, move |s| {
                while go2.load(Ordering::SeqCst) < 1 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(unsafe { SSL_key_update(s.ssl().as_ptr(), 1) }, 1);
                s.write_all(b"x").unwrap();
                while go2.load(Ordering::SeqCst) < 2 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let mut b = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    match s.read(&mut b) {
                        Ok(0) => break format!("peer: EOF after {total}"),
                        Ok(n) => total += n,
                        Err(e) => break format!("peer: error after {total}: {e}"),
                    }
                }
            });
            assert_eq!(z.handshake(), NBTLS_OK);
            set_sndbuf(&z.sock, 8192);
            let data = vec![7u8; len];
            let mut n = 0usize;
            let mut filled = 0usize;
            loop {
                match unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) } {
                    NBTLS_OK => {
                        filled += n;
                        assert!(filled < 4 << 20, "never blocked (buffers not bounded?)");
                    }
                    NBTLS_WANT_WRITE => break,
                    o => panic!(
                        "fill: {} after {filled} bytes in {len}-byte writes: {} (errno {})",
                        status_name(o),
                        z.last_error(),
                        unsafe { nbtls_last_errno(z.s) }
                    ),
                }
            }
            go.store(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            // duplex loop without the peer draining: R W R W ...
            let mut seq = Vec::new();
            let mut b = [0u8; 16];
            let mut failed = None;
            for i in 0..12 {
                let st = if i % 2 == 0 {
                    unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) }
                } else {
                    unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) }
                };
                seq.push(format!(
                    "{}{}",
                    if i % 2 == 0 { "R:" } else { "W:" },
                    status_name(st)
                ));
                if st == NBTLS_ERROR || st == NBTLS_TRUNCATED {
                    failed = Some(z.last_error());
                    break;
                }
            }
            go.store(2, Ordering::SeqCst);
            let mut tail = String::new();
            if failed.is_none() {
                let st = z.drive(|| unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) });
                tail = format!("final write {}", status_name(st));
                if st != NBTLS_OK {
                    tail.push_str(&format!(" ({})", z.last_error()));
                } else {
                    let _ = z.drive(|| unsafe { nbtls_shutdown(z.s) });
                }
            }
            drop(z);
            let peer_saw = t.join().unwrap();
            eprintln!(
                "KU2 len={len:<6} {} {:?} | {tail} | {}",
                seq.join(" "),
                failed,
                peer_saw.split(" after").next().unwrap()
            );
        }
    }
}

/// Measurement: socket buffer bytes vs mbuf memory while the peer does not
/// read, per nbtls_write size (TLS record size). Prints the kernel's view
/// (FreeBSD `netstat -x`, Linux `ss -m`) of both sockets. Bounded by SOCKBUF.
#[test]
#[ignore = "measurement; run explicitly"]
fn sockbuf_mbuf_probe() {
    for &len in &[100usize, 1000, 16384] {
        let (z, p) = established(0);
        let go = Arc::new(AtomicBool::new(false));
        let go2 = go.clone();
        let peer_port = p.local_addr().unwrap().port();
        let t = peer(p, move |_| {
            while !go2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        assert_eq!(z.handshake(), NBTLS_OK);
        let data = vec![7u8; len];
        let (mut n, mut filled) = (0usize, 0usize);
        let mut blocked = false;
        loop {
            match unsafe { nbtls_write(z.s, data.as_ptr(), len, &mut n) } {
                NBTLS_OK => filled += n,
                NBTLS_WANT_WRITE => {
                    blocked = true;
                    break;
                }
                o => panic!("fill {len}: {} {}", status_name(o), z.last_error()),
            }
            if filled >= 1 << 20 {
                break; // stop at 1 MiB either way
            }
        }
        eprintln!("MBUF len={len}: blocked={blocked}");
        std::thread::sleep(Duration::from_millis(100));
        let (cmd, args): (&str, Vec<&str>) = if cfg!(target_os = "freebsd") {
            ("netstat", vec!["-x", "-n", "-p", "tcp"])
        } else {
            ("ss", vec!["-tmn"])
        };
        let out = std::process::Command::new(cmd)
            .args(&args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let port = format!("{peer_port}");
        let mut lines: Vec<String> = Vec::new();
        let all: Vec<&str> = out.lines().collect();
        for (i, l) in all.iter().enumerate() {
            if l.contains(&port) {
                lines.push(l.split_whitespace().collect::<Vec<_>>().join(" "));
                if !cfg!(target_os = "freebsd") {
                    if let Some(next) = all.get(i + 1) {
                        lines.push(next.trim().to_string());
                    }
                }
            }
        }
        if cfg!(target_os = "freebsd") {
            if let Some(h) = all
                .iter()
                .find(|l| l.contains("R-HIWA") || l.contains("R-MBUF"))
            {
                eprintln!(
                    "MBUF header: {}",
                    h.split_whitespace().collect::<Vec<_>>().join(" ")
                );
            }
        }
        eprintln!(
            "MBUF len={len} filled={filled} (records of {len}+overhead)\n  {}",
            lines.join("\n  ")
        );
        go.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }
}

/// Probe 3 (one thread, deterministic order): a write is pending (WANT_WRITE),
/// then the peer sends `kus` x (KeyUpdate requested + 1 byte); nbtls reads
/// them all without retrying the write; then the write is retried.
#[test]
#[ignore = "observation; run explicitly"]
fn ku_many_while_write_pending_probe() {
    for &kus in &[1usize, 2, 3] {
        for &kind in &[1, 0] {
            let (z, p) = established(0);
            let go = Arc::new(std::sync::atomic::AtomicU8::new(0));
            let go2 = go.clone();
            let t = peer(p, move |s| {
                while go2.load(Ordering::SeqCst) < 1 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                for _ in 0..kus {
                    assert_eq!(unsafe { SSL_key_update(s.ssl().as_ptr(), kind) }, 1);
                    s.write_all(b"x").unwrap();
                }
                while go2.load(Ordering::SeqCst) < 2 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let mut b = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    match s.read(&mut b) {
                        Ok(0) => break format!("EOF after {total}"),
                        Ok(n) => total += n,
                        Err(e) => break format!("error after {total}: {e}"),
                    }
                }
            });
            assert_eq!(z.handshake(), NBTLS_OK);
            set_sndbuf(&z.sock, 8192);
            let data = vec![7u8; 16384];
            let (mut n, mut filled) = (0usize, 0usize);
            loop {
                match unsafe { nbtls_write(z.s, data.as_ptr(), data.len(), &mut n) } {
                    NBTLS_OK => filled += n,
                    NBTLS_WANT_WRITE => break,
                    o => panic!("fill: {}", status_name(o)),
                }
                assert!(filled < 4 << 20, "never blocked");
            }
            go.store(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            let mut seq = Vec::new();
            let mut got = 0;
            let mut b = [0u8; 16];
            let mut err = String::new();
            while got < kus {
                let st = z.drive(|| unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) });
                seq.push(status_name(st));
                if st != NBTLS_OK {
                    err = z.last_error();
                    break;
                }
                got += n;
            }
            go.store(2, Ordering::SeqCst);
            let mut tail = String::from("-");
            if err.is_empty() {
                let st = z.drive(|| unsafe { nbtls_write(z.s, data.as_ptr(), data.len(), &mut n) });
                tail = format!("retry {}", status_name(st));
                if st != NBTLS_OK {
                    tail.push_str(&format!(" ({})", z.last_error()));
                } else {
                    let _ = z.drive(|| unsafe { nbtls_shutdown(z.s) });
                }
            }
            drop(z);
            let peer_saw = t.join().unwrap();
            eprintln!(
                "KU3 kus={kus} kind={kind} reads {seq:?} {err} | {tail} | peer {}",
                peer_saw.split(" after").next().unwrap()
            );
        }
    }
}

extern "C" {
    fn SSL_set_post_handshake_auth(ssl: *mut ffi::SSL, val: libc::c_int);
    fn SSL_verify_client_post_handshake(ssl: *mut ffi::SSL) -> libc::c_int;
}

/// A TLS 1.3 nbtls client that allows post-handshake auth, presenting `chain`
/// (`split` > 0: SSL_set_split_send_fragment), and the peer's socket.
fn pha_client(chain: &Chain, split: i64) -> (Nb, TcpStream) {
    let (zs, ps) = tcp_pair();
    zs.set_nonblocking(true).unwrap();
    let mut cb = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client()).unwrap();
    cb.set_verify(openssl::ssl::SslVerifyMode::NONE);
    cb.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_3))
        .unwrap();
    chain.install(&mut cb);
    let ssl = Ssl::new(&cb.build()).unwrap();
    unsafe { SSL_set_post_handshake_auth(ssl.as_ptr(), 1) };
    if split > 0 {
        assert_eq!(
            unsafe {
                ffi::SSL_ctrl(
                    ssl.as_ptr(),
                    125, /* SET_SPLIT_SEND_FRAGMENT */
                    split as libc::c_long,
                    std::ptr::null_mut(),
                )
            },
            1
        );
    }
    let s = unsafe { nbtls_new(ssl.as_ptr().cast(), zs.as_raw_fd(), NBTLS_ROLE_CLIENT, 0) };
    assert!(!s.is_null());
    let z = Nb {
        s,
        ssl,
        sock: zs,
        waiter: RefCell::new(Waiter::from_env()),
    };
    (z, ps)
}

const PHA_LEN: usize = 16384;

/// Write `data` (PHA_LEN) until the path is full end to end (our send buffer
/// of 8 KiB and the peer's receive buffer): WANT_WRITE and no writability for
/// 200 ms. The last write stays pending, the rest of its record in the spill.
/// Returns the bytes reported written.
fn fill_path(z: &Nb, data: &[u8]) -> usize {
    set_sndbuf(&z.sock, 8192);
    let (mut n, mut wrote) = (0usize, 0usize);
    loop {
        match unsafe { nbtls_write(z.s, data.as_ptr(), data.len(), &mut n) } {
            NBTLS_OK => wrote += n,
            NBTLS_WANT_WRITE => {
                let mut pfd = libc::pollfd {
                    fd: z.fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut pfd, 1, 200) } == 0 {
                    return wrote;
                }
            }
            o => panic!("write before block: {} {}", status_name(o), z.last_error()),
        }
        assert!(wrote < 4 << 20, "never blocked");
    }
}

/// Complete the write `fill_path` left pending and shut down; returns its count.
fn finish_pha_client(z: &Nb, data: &[u8]) -> usize {
    let mut n = 0usize;
    let w = z.drive(|| unsafe { nbtls_write(z.s, data.as_ptr(), data.len(), &mut n) });
    assert_eq!(w, NBTLS_OK, "{}", z.last_error());
    assert_eq!(
        z.drive(|| unsafe { nbtls_shutdown(z.s) }),
        NBTLS_OK,
        "{}",
        z.last_error()
    );
    n
}

/// W2 (post-quantum answers): nbtls client with post-handshake auth and the
/// path full end to end (a write pending, the spill holding the rest of a
/// record); the peer then sends CertificateRequest + "x" and does not read.
/// The client's answer (A17: written inside SSL_read) goes to the spill as
/// answer-class bytes (W2c) and must not fail the read; the peer gets every
/// byte. Chains up to an SLH-DSA-SHA2-256f CA (answer 107,576 B). Before the
/// W2 revision ML-DSA-87/SLH-DSA-SHA2-256s failed here with ENOBUFS.
/// Not here: an answer cut into tiny records (split_send_fragment, A21).
/// Filling the path with tiny records pins one mbuf per record in a peer
/// that does not read (FreeBSD 15.1 does not bound it): ~240,000 for split 1,
/// which took the FreeBSD test host's network down (2026-12-22). Answer-class bytes
/// in many writes are covered by the model (`w2_one_answer_at_a_time`), the
/// split-1 answer itself by A21 with a reading peer.
#[test]
fn w2_pha_answer_with_full_socket() {
    let cases: [(&str, &str, i64); 7] = [
        ("EC", "EC", 0),
        ("ML-DSA-44", "ML-DSA-44", 0),
        ("ML-DSA-65", "ML-DSA-65", 0),
        ("ML-DSA-87", "ML-DSA-87", 0),
        ("ML-DSA-65", "SLH-DSA-SHA2-128s", 0),
        ("ML-DSA-87", "SLH-DSA-SHA2-256s", 0),
        ("ML-DSA-87", "SLH-DSA-SHA2-256f", 0),
    ];
    for (l, c, split) in cases {
        let chain = Chain::new(l, c);
        let (z, ps) = pha_client(&chain, split);

        let (go, sent, done) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (go2, sent2, done2) = (go.clone(), sent.clone(), done.clone());
        let t = std::thread::spawn(move || {
            let mut sb =
                openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_server()).unwrap();
            Chain::new("EC", "EC").install(&mut sb);
            sb.set_verify_callback(
                openssl::ssl::SslVerifyMode::PEER
                    | openssl::ssl::SslVerifyMode::from_bits_retain(SSL_VERIFY_POST_HANDSHAKE),
                |_, _| true,
            );
            set_max_cert_list(&mut sb, 1 << 20);
            let mut st = SslStream::new(Ssl::new(&sb.build()).unwrap(), ps).unwrap();
            st.accept().expect("peer handshake");
            while !go2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                unsafe { SSL_verify_client_post_handshake(st.ssl().as_ptr()) },
                1
            );
            assert_eq!(
                unsafe { ffi::SSL_do_handshake(st.ssl().as_ptr()) },
                1,
                "send CertificateRequest"
            );
            st.write_all(b"x").unwrap();
            sent2.store(true, Ordering::SeqCst);
            while !done2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut b = vec![0u8; 65536];
            let mut total = 0usize;
            loop {
                match st.read(&mut b) {
                    Ok(0) => break Ok(total),
                    Ok(n) => total += n,
                    Err(e) => break Err(format!("after {total}: {e}")),
                }
            }
        });
        assert_eq!(z.handshake(), NBTLS_OK, "{}", z.last_error());
        let data = vec![7u8; PHA_LEN];
        let mut n = 0usize;
        let mut wrote = fill_path(&z, &data);
        go.store(true, Ordering::SeqCst);
        while !sent.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut b = [0u8; 16];
        let st = z.drive(|| unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) });
        let (err, eno) = (z.last_error(), unsafe { nbtls_last_errno(z.s) });
        done.store(true, Ordering::SeqCst);
        let peer = if st == NBTLS_OK {
            wrote += finish_pha_client(&z, &data);
            drop(z);
            let p = t.join().unwrap();
            assert_eq!(p, Ok(wrote), "{}", chain.name());
            format!("peer got all {wrote} B")
        } else {
            drop(z);
            format!("peer {:?}", t.join().unwrap())
        };
        println!(
            "W2 PHA {:<28} split {split}: filled {wrote} B, read {} {err} errno {eno} | {peer}",
            chain.name(),
            status_name(st)
        );
        assert_eq!(
            st,
            NBTLS_OK,
            "{} split {split}: {err} errno {eno}",
            chain.name()
        );
    }
}

/// W1 / S11 (post-handshake auth, a peer that waits for the answer): as above,
/// but the peer sends only the CertificateRequest, starts to read once the
/// client's read has met it, and sends nothing more until the client's
/// certificate has arrived. The answer is written inside SSL_read and stays
/// (partly) in the spill; `nbtls_read` must then also wait for writability, or
/// both sides wait for each other. Once the
/// certificate is in, the peer sends "x"; the client reads it, finishes its
/// write and shuts down; the peer gets every byte.
#[test]
fn w1_pha_answer_peer_waits() {
    for (l, c) in [("EC", "EC"), ("ML-DSA-87", "SLH-DSA-SHA2-256f")] {
        let chain = Chain::new(l, c);
        let (z, ps) = pha_client(&chain, 0);
        let (go, sent, answered) = <(Arc<AtomicBool>, Arc<AtomicBool>, Arc<AtomicBool>)>::default();
        let (go2, sent2, answered2) = (go.clone(), sent.clone(), answered.clone());
        let t = std::thread::spawn(move || {
            let mut sb =
                openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_server()).unwrap();
            Chain::new("EC", "EC").install(&mut sb);
            let got_cert = Arc::new(AtomicBool::new(false));
            let got_cert2 = got_cert.clone();
            sb.set_verify_callback(
                openssl::ssl::SslVerifyMode::PEER
                    | openssl::ssl::SslVerifyMode::from_bits_retain(SSL_VERIFY_POST_HANDSHAKE),
                move |_, _| {
                    got_cert2.store(true, Ordering::SeqCst);
                    true
                },
            );
            set_max_cert_list(&mut sb, 1 << 20);
            let mut st = SslStream::new(Ssl::new(&sb.build()).unwrap(), ps).unwrap();
            st.accept().expect("peer handshake");
            while !go2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                unsafe { SSL_verify_client_post_handshake(st.ssl().as_ptr()) },
                1
            );
            assert_eq!(
                unsafe { ffi::SSL_do_handshake(st.ssl().as_ptr()) },
                1,
                "send CertificateRequest"
            );
            sent2.store(true, Ordering::SeqCst);
            while !answered2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            // read (application data, then the answer) until the certificate
            // is in; poll the flag between reads
            st.get_ref()
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            let mut b = vec![0u8; 65536];
            let mut total = 0usize;
            let deadline = std::time::Instant::now() + T + Duration::from_secs(5);
            while !got_cert.load(Ordering::SeqCst) {
                if std::time::Instant::now() > deadline {
                    return Err(format!("no certificate after {total} B"));
                }
                match st.read(&mut b) {
                    Ok(0) => return Err(format!("EOF before the certificate, after {total} B")),
                    Ok(n) => total += n,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(e) => return Err(format!("after {total}: {e}")),
                }
            }
            st.get_ref().set_read_timeout(None).unwrap();
            st.write_all(b"x").unwrap();
            loop {
                match st.read(&mut b) {
                    Ok(0) => break Ok(total),
                    Ok(n) => total += n,
                    Err(e) => break Err(format!("after {total}: {e}")),
                }
            }
        });
        assert_eq!(z.handshake(), NBTLS_OK, "{}", z.last_error());
        let data = vec![7u8; PHA_LEN];
        let mut wrote = fill_path(&z, &data);
        go.store(true, Ordering::SeqCst);
        while !sent.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let (mut b, mut n) = ([0u8; 16], 0usize);
        let mut read = || unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) };
        // the request is in our socket; the peer does not read yet, so nothing drains
        let first = read();
        answered.store(true, Ordering::SeqCst); // before any assertion: the peer waits for it
        let st = z.drive(&mut read);
        assert_eq!(st, NBTLS_OK, "{}: {}", chain.name(), z.last_error());
        assert_eq!(&b[..n], b"x");
        wrote += finish_pha_client(&z, &data);
        drop(z);
        let p = t.join().unwrap();
        assert_eq!(p, Ok(wrote), "{}", chain.name());
        assert_eq!(
            status_name(first),
            "WANT_EITHER",
            "{}: with the answer held",
            chain.name()
        );
    }
}

/// S11 (the opposite peer): our write is blocked, and the peer reads only after
/// we have read what it sends. The socket never becomes writable meanwhile, so
/// `nbtls_read`, called before the data arrived, must also wait for readability.
#[test]
fn s11_read_while_write_blocked() {
    let (z, ps) = pha_client(&Chain::new("EC", "EC"), 0);
    let t = std::thread::spawn(move || {
        let mut sb =
            openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_server()).unwrap();
        Chain::new("EC", "EC").install(&mut sb);
        let mut st = SslStream::new(Ssl::new(&sb.build()).unwrap(), ps).unwrap();
        st.accept().expect("peer handshake");
        st
    });
    assert_eq!(z.handshake(), NBTLS_OK, "{}", z.last_error());
    let mut peer = t.join().unwrap();
    let data = vec![7u8; PHA_LEN];
    let mut wrote = fill_path(&z, &data);
    let (mut b, mut n) = ([0u8; 16], 0usize);
    let mut read = || unsafe { nbtls_read(z.s, b.as_mut_ptr(), b.len(), &mut n) };
    let first = read();
    let mut sent = false;
    let st = z.drive(|| {
        if !sent {
            sent = true;
            peer.write_all(b"x").unwrap(); // after the read that found nothing
            return first; // wait for exactly what that read asked for
        }
        read()
    });
    assert_eq!(st, NBTLS_OK, "{}", z.last_error());
    assert_eq!(&b[..n], b"x");
    assert_eq!(status_name(first), "WANT_EITHER");
    let t = std::thread::spawn(move || {
        let mut all = Vec::new();
        peer.read_to_end(&mut all).map(|_| all.len()).unwrap()
    });
    wrote += finish_pha_client(&z, &data);
    drop(z);
    assert_eq!(t.join().unwrap(), wrote);
}

/// Probe (W1/W2, caller's record cutting): nbtls server whose SSL has a small
/// `split_send_fragment` (one SSL_write_ex of 16 KiB → many records, A21),
/// writing into a full socket. Observation only. Each tiny record pins an
/// mbuf in the peer while it does not read (unbounded on FreeBSD 15.1): the
/// loop is capped at 2,000 calls, and the probe must not run in parallel
/// with other socket tests (`--test-threads=1`).
#[test]
#[ignore = "observation; run explicitly"]
fn w2_split_send_fragment_probe() {
    for split in [16384i64, 4096, 512, 64, 1] {
        let (zs, ps) = tcp_pair();
        zs.set_nonblocking(true).unwrap();
        let ssl = Ssl::new(&server_ctx(Opts::default())).unwrap();
        assert_eq!(
            unsafe {
                ffi::SSL_ctrl(
                    ssl.as_ptr(),
                    125, /* SET_SPLIT_SEND_FRAGMENT */
                    split as libc::c_long,
                    std::ptr::null_mut(),
                )
            },
            1
        );
        let s = unsafe { nbtls_new(ssl.as_ptr().cast(), zs.as_raw_fd(), NBTLS_ROLE_SERVER, 0) };
        assert!(!s.is_null());
        let z = Nb {
            s,
            ssl,
            sock: zs,
            waiter: RefCell::new(Waiter::from_env()),
        };
        let go = Arc::new(AtomicBool::new(false));
        let go2 = go.clone();
        let t = peer(ps, move |s| {
            while !go2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut b = vec![0u8; 65536];
            let mut total = 0usize;
            loop {
                match s.read(&mut b) {
                    Ok(0) => break Ok(total),
                    Ok(n) => total += n,
                    Err(e) => break Err(format!("after {total}: {e}")),
                }
            }
        });
        assert_eq!(z.handshake(), NBTLS_OK, "{}", z.last_error());
        set_sndbuf(&z.sock, 8192);
        let data = vec![7u8; 16384];
        let (mut n, mut wrote) = (0usize, 0usize);
        let mut outcome = String::new();
        for _ in 0..2_000 {
            match unsafe { nbtls_write(z.s, data.as_ptr(), data.len(), &mut n) } {
                NBTLS_OK => wrote += n,
                NBTLS_WANT_WRITE => {
                    let mut pfd = libc::pollfd {
                        fd: z.fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    if unsafe { libc::poll(&mut pfd, 1, 200) } == 0 {
                        outcome = "blocked (WANT_WRITE)".into();
                        break;
                    }
                }
                o => {
                    outcome = format!("{} {} errno {}", status_name(o), z.last_error(), unsafe {
                        nbtls_last_errno(z.s)
                    });
                    break;
                }
            }
        }
        if outcome.is_empty() {
            // partial-write mode: each SSL_write_ex returns after its first record
            outcome = format!("no block in 2,000 calls ({} B per call)", wrote / 2_000);
        }
        go.store(true, Ordering::SeqCst);
        drop(z);
        let p = t.join().unwrap();
        println!("W2 split {split:>5}: wrote {wrote} B, then {outcome} | peer {p:?}");
    }
}

fn group_name(id: u16) -> Option<String> {
    let p = unsafe { nbtls_group_name(id) };
    (!p.is_null()).then(|| {
        unsafe { std::ffi::CStr::from_ptr(p) }
            .to_str()
            .unwrap()
            .to_owned()
    })
}

/// G1/G2 against an OpenSSL peer: 0 before the handshake, then the IANA
/// codepoint of the group the peer and nbtls agreed on (TLS 1.3 and 1.2),
/// the registry's name for it; nbtls_group(NULL) and unlisted ids.
#[test]
fn g1_g2_negotiated_group() {
    for (groups, tls12, want, name) in [
        ("X25519", false, 29u16, "x25519"),
        ("X25519MLKEM768", false, 4588, "X25519MLKEM768"),
        ("SecP256r1MLKEM768", false, 4587, "SecP256r1MLKEM768"),
        ("SecP384r1MLKEM1024", false, 4589, "SecP384r1MLKEM1024"),
        ("MLKEM768", false, 513, "MLKEM768"),
        ("secp384r1", false, 24, "secp384r1"),
        ("ffdhe2048", false, 256, "ffdhe2048"),
        ("brainpoolP256r1tls13", false, 31, "brainpoolP256r1tls13"),
        ("secp256r1", true, 23, "secp256r1"),
    ] {
        let o = Opts {
            tls12,
            ..Default::default()
        };
        let (zs, ps) = tcp_pair();
        zs.set_nonblocking(true).unwrap();
        let mut sb =
            openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_server()).unwrap();
        Chain::new("EC", "EC").install(&mut sb);
        let v = if tls12 {
            openssl::ssl::SslVersion::TLS1_2
        } else {
            openssl::ssl::SslVersion::TLS1_3
        };
        sb.set_min_proto_version(Some(v)).unwrap();
        sb.set_max_proto_version(Some(v)).unwrap();
        sb.set_groups_list(groups).unwrap();
        let ssl = Ssl::new(&sb.build()).unwrap();
        let s = unsafe { nbtls_new(ssl.as_ptr().cast(), zs.as_raw_fd(), NBTLS_ROLE_SERVER, 0) };
        assert!(!s.is_null());
        let z = Nb {
            s,
            ssl,
            sock: zs,
            waiter: RefCell::new(Waiter::from_env()),
        };
        assert_eq!(
            unsafe { nbtls_group(z.s) },
            0,
            "{groups}: before the handshake"
        );
        let g = groups.to_string();
        let t = std::thread::spawn(move || {
            let mut cb =
                openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client()).unwrap();
            cb.set_verify(openssl::ssl::SslVerifyMode::NONE);
            cb.set_min_proto_version(Some(v)).unwrap();
            cb.set_max_proto_version(Some(v)).unwrap();
            cb.set_groups_list(&g).unwrap();
            let mut st = SslStream::new(Ssl::new(&cb.build()).unwrap(), ps).unwrap();
            st.connect().expect("peer handshake");
            let mut b = [0u8; 1];
            let _ = st.read(&mut b);
        });
        assert_eq!(z.handshake(), NBTLS_OK, "{groups}: {}", z.last_error());
        let id = unsafe { nbtls_group(z.s) };
        assert_eq!(id, want, "{groups} (tls12 {})", o.tls12);
        assert_eq!(group_name(id).as_deref(), Some(name));
        assert_eq!(unsafe { ERR_peek_error() }, 0, "M6");
        drop(z);
        t.join().unwrap();
    }
    assert_eq!(unsafe { nbtls_group(std::ptr::null()) }, 0);
    for id in [0u16, 1, 4590, 65535] {
        assert_eq!(group_name(id), None, "{id}");
    }
}
