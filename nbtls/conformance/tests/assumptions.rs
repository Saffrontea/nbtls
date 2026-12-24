// SPDX-License-Identifier: BSD-2-Clause
//! A1–A9: what nbtls assumes about OpenSSL, checked against the real libssl.
//! If one of these fails, CONTRACT.md is wrong, not nbtls.

mod common;

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::ssl::Ssl;
use openssl_sys as ffi;

/// A1: freeing an SSL whose BIO came from SSL_set_fd does not close the fd.
#[test]
fn a1_set_fd_is_noclose() {
    let (s, _c) = tcp_pair();
    let ssl = socket_ssl(&server_ctx(Opts::default()), &s);
    drop(ssl); // SSL_free
    let r = unsafe { libc::fcntl(s.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(r, -1, "fd was closed by SSL_free (errno {})", errno());
}

/// A2: *_ex return 1 + count on success, 0 + WANT_READ when nothing to read.
#[test]
fn a2_ex_return_convention() {
    let p = handshake(Opts::default(), Opts::default());
    let (r, n) = write_ex(&p.server, b"hello");
    assert_eq!((r, n), (1, 5));
    assert_eq!(read_exact(&p.client, 5), b"hello");
    p.client_sock.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 16];
    let (r, _) = read_ex(&p.client, &mut buf);
    assert_eq!(r, 0);
    assert_eq!(get_error(&p.client, r), ffi::SSL_ERROR_WANT_READ);
}

/// Fill the server's send path until a write returns WANT_WRITE. Returns the
/// results of the successful calls.
fn fill(p: &Pair, chunk: &[u8]) -> Vec<usize> {
    p.server_sock.set_nonblocking(true).unwrap();
    set_sndbuf(&p.server_sock, 8192);
    let mut ok = Vec::new();
    let mut total = 0usize;
    for _ in 0..100_000 {
        // byte cap: FreeBSD 15.1 does not bound a non-reading receiver for small
        // TCP_NODELAY segments (see VERIFICATION.md), so WANT_WRITE may never come
        assert!(total < 4 << 20, "never blocked within 4 MiB");
        let (r, n) = write_ex(&p.server, chunk);
        if r == 1 {
            ok.push(n);
            total += n;
            continue;
        }
        assert_eq!(
            get_error(&p.server, r),
            ffi::SSL_ERROR_WANT_WRITE,
            "{}",
            openssl::error::ErrorStack::get()
        );
        return ok;
    }
    panic!("never blocked");
}

/// One large SSL_write_ex retried (same buffer) on WANT_WRITE while the peer
/// drains slowly. Returns the byte count of the first success.
fn first_success_of_big_write(o: Opts, sndbuf: libc::c_int) -> usize {
    let big = vec![7u8; 4 << 20];
    let p = handshake(o, Opts::default());
    p.server_sock.set_nonblocking(true).unwrap();
    set_sndbuf(&p.server_sock, sndbuf);
    let Pair {
        server,
        server_sock,
        client,
        client_sock: _cs,
    } = p;
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        loop {
            std::thread::sleep(Duration::from_millis(1));
            let (r, _) = read_ex(&client, &mut buf);
            if r != 1 {
                return;
            }
        }
    });
    let mut first = None;
    for _ in 0..100_000 {
        let (r, n) = write_ex(&server, &big);
        if r == 1 {
            first = Some(n);
            break;
        }
        assert_eq!(
            get_error(&server, r),
            ffi::SSL_ERROR_WANT_WRITE,
            "{}",
            openssl::error::ErrorStack::get()
        );
        std::thread::sleep(Duration::from_micros(200));
    }
    // Close the transport too: freeing the SSL alone leaves the fd open and the
    // reader blocked in read(2) forever (that deadlocked an earlier version).
    drop(server);
    let _ = server_sock.shutdown(std::net::Shutdown::Both);
    drop(server_sock);
    let _ = reader.join();
    first.expect("write never succeeded")
}

/// A3: with ENABLE_PARTIAL_WRITE, a call that gets at least one whole record
/// out returns at once with that much (one 16 KiB record when SO_SNDBUF holds
/// a record). A call *retried after WANT_WRITE* keeps writing until the whole
/// buffer is done or it blocks again (observed with SO_SNDBUF < one record:
/// one success of all 4 MiB) — informational, not pinned (OpenSSL-version
/// dependent). Without the mode a success always covers all bytes.
#[test]
fn a3_partial_write() {
    let big = 4 << 20;
    let n = first_success_of_big_write(
        Opts {
            partial: true,
            ..Default::default()
        },
        64 << 10,
    );
    eprintln!("A3 partial mode, SO_SNDBUF 64K: first success {n} of {big}");
    assert!(
        n > 0 && n < big,
        "no partial success with room for a record: {n}"
    );
    let n = first_success_of_big_write(
        Opts {
            partial: true,
            ..Default::default()
        },
        8192,
    );
    eprintln!(
        "A3 partial mode, SO_SNDBUF 8K (retry path): first success {n} of {big} (informational)"
    );
    assert!(n > 0 && n <= big);
    let n = first_success_of_big_write(Opts::default(), 64 << 10);
    assert_eq!(n, big, "partial write without the mode");
}

/// A4: after WANT_WRITE, retrying with a *different pointer to the same bytes*
/// works only with ACCEPT_MOVING_WRITE_BUFFER (else SSL_R_BAD_WRITE_RETRY).
#[test]
fn a4_moving_write_buffer() {
    let chunk = vec![9u8; 64 << 10];
    for moving in [true, false] {
        let p = handshake(
            Opts {
                moving,
                ..Default::default()
            },
            Opts::default(),
        );
        let sent_before: usize = fill(&p, &chunk).iter().sum();
        let moved = chunk.clone(); // same bytes, different address
        assert_ne!(moved.as_ptr(), chunk.as_ptr());
        if moving {
            // drain on the client so the retry can complete
            let Pair {
                server,
                server_sock: _ss,
                client,
                client_sock: _cs,
            } = p;
            let total = sent_before + moved.len();
            let reader = std::thread::spawn(move || read_exact(&client, total).len());
            let mut done = false;
            for _ in 0..10_000 {
                let (r, n) = write_ex(&server, &moved);
                if r == 1 {
                    assert_eq!(n, moved.len());
                    done = true;
                    break;
                }
                assert_eq!(
                    get_error(&server, r),
                    ffi::SSL_ERROR_WANT_WRITE,
                    "{}",
                    openssl::error::ErrorStack::get()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(done, "moved retry never completed");
            assert_eq!(reader.join().unwrap(), total);
        } else {
            let (r, _) = write_ex(&p.server, &moved);
            assert_eq!(r, 0);
            assert_eq!(get_error(&p.server, r), ffi::SSL_ERROR_SSL);
            let e = openssl::error::ErrorStack::get();
            let reason = e
                .errors()
                .first()
                .and_then(|e| e.reason())
                .unwrap_or("")
                .to_string();
            assert!(reason.contains("bad write retry"), "got: {e}");
        }
    }
}

/// What a client read reports when the server's transport goes away.
fn read_after_peer_close(
    server_opts: Opts,
    client_opts: Opts,
    rst: bool,
) -> (libc::c_int, i32, String) {
    let p = handshake(server_opts, client_opts);
    if rst {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                p.server_sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&l as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as u32,
            )
        };
    }
    let Pair {
        server,
        server_sock,
        client,
        client_sock: _cs,
    } = p;
    drop(server); // SSL_free: no close_notify
    drop(server_sock); // close(2): FIN, or RST with linger 0
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 64];
    unsafe { ffi::ERR_clear_error() };
    let (r, _) = read_ex(&client, &mut buf);
    let err = errno();
    let e = get_error(&client, r);
    let q = openssl::error::ErrorStack::get().to_string();
    assert_eq!(r, 0);
    (e, err, q)
}

/// A5 (observed + pinned): FIN without close_notify → OpenSSL 3 reports
/// SSL_ERROR_SSL / "unexpected eof while reading" (not SSL_ERROR_SYSCALL+0);
/// with SSL_OP_IGNORE_UNEXPECTED_EOF it is SSL_ERROR_ZERO_RETURN (so nbtls must
/// not set that option, or truncation would look like EOF). RST → SYSCALL.
#[test]
fn a5_peer_close_without_close_notify() {
    let (e, err, q) = read_after_peer_close(Opts::default(), Opts::default(), false);
    eprintln!("A5 FIN: SSL_get_error={e} errno={err} queue={q}");
    assert_eq!(e, ffi::SSL_ERROR_SSL, "FIN: errno={err} queue={q}");
    assert!(q.contains("unexpected eof while reading"), "FIN queue: {q}");

    let (e, err, q) = read_after_peer_close(
        Opts::default(),
        Opts {
            ignore_unexpected_eof: true,
            ..Default::default()
        },
        false,
    );
    eprintln!("A5 FIN+IGNORE_UNEXPECTED_EOF: SSL_get_error={e} errno={err} queue={q}");
    assert_eq!(e, ffi::SSL_ERROR_ZERO_RETURN);

    let (e, err, q) = read_after_peer_close(Opts::default(), Opts::default(), true);
    eprintln!("A5 RST: SSL_get_error={e} errno={err} queue={q}");
    assert_eq!(e, ffi::SSL_ERROR_SYSCALL, "RST: errno={err} queue={q}");
    assert_eq!(err, libc::ECONNRESET);
}

/// A6a: with nothing pending, SSL_shutdown returns 0 (close_notify sent, the
/// peer's not yet seen) and the peer reads SSL_ERROR_ZERO_RETURN.
#[test]
fn a6a_shutdown_clean() {
    let p = handshake(Opts::default(), Opts::default());
    let r = unsafe { ffi::SSL_shutdown(p.server.as_ptr()) };
    assert_eq!(r, 0, "{}", openssl::error::ErrorStack::get());
    let mut buf = [0u8; 16];
    let (r, _) = read_ex(&p.client, &mut buf);
    assert_eq!(get_error(&p.client, r), ffi::SSL_ERROR_ZERO_RETURN);
}

/// A6b (observed, pinned): SSL_shutdown while an SSL_write is still pending
/// (it returned WANT_WRITE and was not retried) can claim progress — retries
/// return WANT_READ and SSL_get_shutdown has SSL_SENT_SHUTDOWN — while the
/// pending record and the close_notify stay inside OpenSSL and never reach the
/// peer. Hence nbtls refuses nbtls_shutdown while a write is pending (S8, O3).
#[test]
fn a6b_shutdown_with_pending_write_strands_close_notify() {
    let p = handshake(
        Opts {
            partial: true,
            ..Default::default()
        },
        Opts::default(),
    );
    let sent: usize = fill(&p, &[5u8; 512]).iter().sum(); // last write pending (WANT_WRITE)
    let Pair {
        server,
        server_sock: _ss,
        client,
        client_sock,
    } = p;
    client_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let reader = std::thread::spawn(move || {
        let (mut total, mut buf) = (0usize, vec![0u8; 64 << 10]);
        loop {
            let (r, n) = read_ex(&client, &mut buf);
            if r != 1 {
                return (total, get_error(&client, r));
            }
            total += n;
        }
    });
    let mut errs = Vec::new();
    for _ in 0..200 {
        let r = unsafe { ffi::SSL_shutdown(server.as_ptr()) };
        let e = if r < 0 { get_error(&server, r) } else { -r };
        errs.push(e);
        if r >= 0 || e == ffi::SSL_ERROR_WANT_READ {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let shut = unsafe { ffi::SSL_get_shutdown(server.as_ptr()) };
    let (got, last) = reader.join().unwrap();
    eprintln!("A6b: shutdown results {errs:?}, SSL_get_shutdown=0x{shut:x}; peer got {got}/{sent} B then SSL_get_error={last}");
    assert_eq!(
        *errs.last().unwrap(),
        ffi::SSL_ERROR_WANT_READ,
        "shutdown did not claim progress: {errs:?}"
    );
    assert_ne!(shut & ffi::SSL_SENT_SHUTDOWN, 0);
    assert_ne!(
        last,
        ffi::SSL_ERROR_ZERO_RETURN,
        "close_notify DID arrive: A6b no longer holds, revisit S8"
    );
}

fn ktls_bits(ssl: &openssl::ssl::SslRef) -> (bool, bool) {
    unsafe {
        let p = ssl.as_ptr();
        (
            ffi::BIO_ctrl(
                ffi::SSL_get_wbio(p),
                BIO_CTRL_GET_KTLS_SEND,
                0,
                std::ptr::null_mut(),
            ) != 0,
            ffi::BIO_ctrl(
                ffi::SSL_get_rbio(p),
                BIO_CTRL_GET_KTLS_RECV,
                0,
                std::ptr::null_mut(),
            ) != 0,
        )
    }
}

/// A7: with SSL_OP_ENABLE_KTLS and a socket BIO, KTLS is on after the
/// handshake (TLS 1.3 / AES-GCM), and data is intact. One-sided only (L1).
#[test]
#[cfg(target_os = "freebsd")]
fn a7_ktls_after_handshake() {
    let p = handshake(
        Opts {
            ktls: true,
            ..Default::default()
        },
        Opts::default(),
    );
    assert_eq!(ktls_bits(&p.server), (true, true), "server KTLS (tx, rx)");
    assert_eq!(ktls_bits(&p.client), (false, false), "client has KTLS off");
    let data: Vec<u8> = (0..(1 << 20)).map(|i| (i % 251) as u8).collect();
    let Pair {
        server,
        server_sock: _ss,
        client,
        client_sock: _cs,
    } = p;
    let d2 = data.clone();
    let t = std::thread::spawn(move || {
        let got = read_exact(&client, d2.len());
        assert!(got == d2, "server→client corrupted");
        let (r, n) = write_ex(&client, &d2);
        assert_eq!((r, n), (1, d2.len()));
    });
    assert_eq!(write_ex(&server, &data), (1, data.len()));
    let back = read_exact(&server, data.len());
    t.join().unwrap();
    assert!(back == data, "client→server corrupted (KTLS RX)");

    let p = handshake(Opts::default(), Opts::default());
    assert_eq!(
        ktls_bits(&p.server),
        (false, false),
        "no KTLS without the option"
    );
}

/// A8: OpenSSL's error queue is per thread.
#[test]
fn a8_error_queue_per_thread() {
    unsafe { ffi::ERR_clear_error() };
    // provoke an error on this thread: PEM parse of garbage
    let garbage = b"not a certificate";
    unsafe {
        let bio = ffi::BIO_new_mem_buf(garbage.as_ptr().cast(), garbage.len() as libc::c_int);
        assert!(
            ffi::PEM_read_bio_X509(bio, std::ptr::null_mut(), None, std::ptr::null_mut()).is_null()
        );
        ffi::BIO_free_all(bio);
    }
    assert_ne!(
        unsafe { common::ERR_peek_error() },
        0,
        "no error queued on this thread"
    );
    let other = std::thread::spawn(|| unsafe { common::ERR_peek_error() })
        .join()
        .unwrap();
    assert_eq!(other, 0, "another thread sees this thread's error");
    unsafe { ffi::ERR_clear_error() };
}

extern "C" {
    fn ERR_new();
    fn ERR_set_error(lib: libc::c_int, reason: libc::c_int, fmt: *const libc::c_char, ...);
    fn ERR_peek_last_error() -> libc::c_ulong;
    fn ERR_get_error() -> libc::c_ulong;
    fn ERR_set_mark() -> libc::c_int;
    fn ERR_pop_to_mark() -> libc::c_int;
}

fn queue_pem_error() {
    let garbage = b"not a certificate";
    unsafe {
        let bio = ffi::BIO_new_mem_buf(garbage.as_ptr().cast(), garbage.len() as libc::c_int);
        assert!(
            ffi::PEM_read_bio_X509(bio, std::ptr::null_mut(), None, std::ptr::null_mut()).is_null()
        );
        ffi::BIO_free_all(bio);
    }
}

/// A16: ERR_peek_error() == 0 means the queue holds nothing anyone can see
/// (no ERR_peek_* / ERR_get_* returns a code, so SSL_get_error is unaffected):
/// nbtls skips ERR_clear_error (~100 ns, 16 slots) then (M6 unchanged).
#[test]
fn a16_peek_zero_means_nothing_to_clear() {
    unsafe {
        ffi::ERR_clear_error();
        assert_eq!(common::ERR_peek_error(), 0);
        // one error, many errors (the 16-slot ring wraps), an error with data
        queue_pem_error();
        assert_ne!(common::ERR_peek_error(), 0);
        for _ in 0..40 {
            queue_pem_error();
        }
        assert_ne!(common::ERR_peek_error(), 0, "after the ring wrapped");
        ffi::ERR_clear_error();
        assert_eq!(common::ERR_peek_error(), 0);
        // mark on an empty queue, error, pop to mark: empty again
        ERR_set_mark();
        queue_pem_error();
        ERR_pop_to_mark();
        assert_eq!(
            common::ERR_peek_error(),
            0,
            "pop_to_mark leaves an empty queue"
        );
        assert_eq!(ERR_peek_last_error(), 0);
        // an entry raised with code 0 (lib 0, reason 0): peek says 0, and so does everything else
        ERR_new();
        ERR_set_error(0, 0, std::ptr::null());
        assert_eq!(common::ERR_peek_error(), 0);
        assert_eq!(ERR_peek_last_error(), 0);
        assert_eq!(ERR_get_error(), 0);
        // a real error after it is still seen
        queue_pem_error();
        assert_ne!(common::ERR_peek_error(), 0);
        ffi::ERR_clear_error();
    }
}

struct Flag(Arc<AtomicBool>);
impl Drop for Flag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A9: SSL_up_ref / SSL_free are a reference count: ex_data is freed only
/// with the last reference, in either order.
#[test]
fn a9_up_ref_is_refcount() {
    let idx = Ssl::new_ex_index::<Flag>().unwrap();
    for caller_frees_first in [true, false] {
        let freed = Arc::new(AtomicBool::new(false));
        let mut ssl = Ssl::new(&server_ctx(Opts::default())).unwrap();
        ssl.set_ex_data(idx, Flag(freed.clone()));
        let raw = ssl.as_ptr();
        assert_eq!(unsafe { SSL_up_ref(raw) }, 1);
        if caller_frees_first {
            drop(ssl);
            assert!(
                !freed.load(Ordering::SeqCst),
                "freed while nbtls still holds a reference"
            );
            unsafe { ffi::SSL_free(raw) };
        } else {
            unsafe { ffi::SSL_free(raw) };
            assert!(
                !freed.load(Ordering::SeqCst),
                "freed while the caller still holds a reference"
            );
            drop(ssl);
        }
        assert!(
            freed.load(Ordering::SeqCst),
            "not freed after the last reference"
        );
    }
}

fn fionread(fd: i32) -> libc::c_int {
    let mut n: libc::c_int = 0;
    unsafe { libc::ioctl(fd, libc::FIONREAD, &mut n) };
    n
}

/// A11: with a socket BIO, SSL_read_ex reports WANT_READ only once read(2)
/// hit EAGAIN: right after it the socket holds no unread bytes — also when
/// only part of a record has arrived (OpenSSL keeps the partial record).
#[test]
fn a11_want_read_means_socket_empty() {
    use std::io::Write as _;
    // client <-> relay <-> server, so we control how much of a record arrives
    let (srv_sock, relay_up) = tcp_pair();
    let (relay_down, cli_sock) = tcp_pair();
    let server = socket_ssl(&server_ctx(Opts::default()), &srv_sock);
    let client = socket_ssl(&client_ctx(Opts::default()), &cli_sock);
    // relay: client->server verbatim; server->client in steps driven by `gate`
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<usize>();
    let (mut up_r, mut down_w) = (
        relay_up.try_clone().unwrap(),
        relay_down.try_clone().unwrap(),
    );
    let (mut down_r, mut up_w) = (relay_down, relay_up);
    std::thread::spawn(move || {
        let mut b = [0u8; 16384];
        while let Ok(n) = std::io::Read::read(&mut down_r, &mut b) {
            if n == 0 || up_w.write_all(&b[..n]).is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        // until the first gate value: pass everything (handshake)
        let mut pending: Vec<u8> = Vec::new();
        let mut b = [0u8; 16384];
        up_r.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut budget: Option<usize> = None;
        loop {
            if let Ok(v) = gate_rx.try_recv() {
                budget = Some(budget.unwrap_or(0) + v);
            }
            match std::io::Read::read(&mut up_r, &mut b) {
                Ok(0) => break,
                Ok(n) => pending.extend_from_slice(&b[..n]),
                Err(_) => {}
            }
            let allow = budget.map_or(pending.len(), |x| x.min(pending.len()));
            if allow > 0 {
                if down_w.write_all(&pending[..allow]).is_err() {
                    break;
                }
                pending.drain(..allow);
                if let Some(x) = budget.as_mut() {
                    *x -= allow;
                }
            }
        }
    });
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        assert_eq!(unsafe { ffi::SSL_do_handshake(server.as_ptr()) }, 1);
        server
    });
    let mut client = client;
    client.set_connect_state();
    assert_eq!(unsafe { ffi::SSL_do_handshake(client.as_ptr()) }, 1);
    let server = t.join().unwrap();
    // drain post-handshake tickets on the client, then gate the relay
    cli_sock.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 4096];
    std::thread::sleep(Duration::from_millis(100));
    let (r, _) = read_ex(&client, &mut buf);
    assert_eq!(get_error(&client, r), ffi::SSL_ERROR_WANT_READ);
    gate_tx.send(0).unwrap(); // from now on: only what the gate allows
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(write_ex(&server, &[0x33; 1000]), (1, 1000)); // one ~1.0 KB record
    gate_tx.send(10).unwrap(); // 10 bytes: header + a sliver of the body
    std::thread::sleep(Duration::from_millis(100));
    let (r, _) = read_ex(&client, &mut buf);
    assert_eq!(
        get_error(&client, r),
        ffi::SSL_ERROR_WANT_READ,
        "partial record must be WANT_READ"
    );
    assert_eq!(
        fionread(cli_sock.as_raw_fd()),
        0,
        "WANT_READ with bytes still in the socket"
    );
    gate_tx.send(1 << 20).unwrap(); // the rest
    std::thread::sleep(Duration::from_millis(100));
    let (r, n) = read_ex(&client, &mut buf);
    assert_eq!((r, n), (1, 1000));
    let (r, _) = read_ex(&client, &mut buf);
    assert_eq!(get_error(&client, r), ffi::SSL_ERROR_WANT_READ);
    assert_eq!(fionread(cli_sock.as_raw_fd()), 0);
}

/// One KeyUpdate round with data both ways. `updater` sends the KeyUpdate;
/// both ends keep exchanging data afterwards.
fn key_update_rounds(
    server_ktls: bool,
    server_updates: bool,
    kind: libc::c_int,
    rounds: usize,
) -> Result<(), String> {
    let p = handshake(
        Opts {
            ktls: server_ktls,
            ..Default::default()
        },
        Opts::default(),
    );
    let Pair {
        server,
        server_sock,
        client,
        client_sock,
    } = p;
    // a failing side must not leave the other blocked in read(2) forever
    for s in [&server_sock, &client_sock] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let t = std::thread::spawn(move || -> Result<(), String> {
        let _cs = client_sock;
        for i in 0..rounds {
            if !server_updates && unsafe { SSL_key_update(client.as_ptr(), kind) } != 1 {
                return Err(format!(
                    "client SSL_key_update failed: {}",
                    openssl::error::ErrorStack::get()
                ));
            }
            let msg = vec![i as u8; 3000];
            let (r, n) = write_ex(&client, &msg);
            if (r, n) != (1, msg.len()) {
                return Err(format!(
                    "client write round {i}: {} {}",
                    get_error(&client, r),
                    openssl::error::ErrorStack::get()
                ));
            }
            let mut got = vec![0u8; 3000];
            let mut have = 0;
            while have < got.len() {
                let (r, n) = read_ex(&client, &mut got[have..]);
                if r != 1 {
                    return Err(format!(
                        "client read round {i}: {} {}",
                        get_error(&client, r),
                        openssl::error::ErrorStack::get()
                    ));
                }
                have += n;
            }
            if got.iter().any(|&b| b != !(i as u8)) {
                return Err(format!("client got corrupted data in round {i}"));
            }
        }
        Ok(())
    });
    for i in 0..rounds {
        if server_updates && unsafe { SSL_key_update(server.as_ptr(), kind) } != 1 {
            let msg = format!(
                "server SSL_key_update failed: {}",
                openssl::error::ErrorStack::get()
            );
            let _ = server_sock.shutdown(std::net::Shutdown::Both);
            let _ = t.join();
            return Err(msg);
        }
        let mut got = vec![0u8; 3000];
        let mut have = 0;
        while have < got.len() {
            let (r, n) = read_ex(&server, &mut got[have..]);
            if r != 1 {
                let msg = format!(
                    "server read round {i}: SSL_get_error={} {}",
                    get_error(&server, r),
                    openssl::error::ErrorStack::get()
                );
                let _ = server_sock.shutdown(std::net::Shutdown::Both);
                let _ = t.join();
                return Err(msg);
            }
            have += n;
        }
        if got.iter().any(|&b| b != i as u8) {
            let _ = server_sock.shutdown(std::net::Shutdown::Both);
            let _ = t.join();
            return Err(format!("server got corrupted data in round {i}"));
        }
        let (r, n) = write_ex(&server, &vec![!(i as u8); 3000]);
        if (r, n) != (1, 3000) {
            let msg = format!(
                "server write round {i}: {} {}",
                get_error(&server, r),
                openssl::error::ErrorStack::get()
            );
            let _ = server_sock.shutdown(std::net::Shutdown::Both);
            let _ = t.join();
            return Err(msg);
        }
    }
    let k = ktls_bits(&server);
    t.join().unwrap()?;
    eprintln!(
        "    server KTLS after {rounds} rounds: tx={} rx={}",
        k.0, k.1
    );
    Ok(())
}

/// Does OpenSSL actually get kernel TLS on this host (module loaded, cipher
/// supported, ...)? KTLS-dependent assumptions are skipped when it does not.
fn ktls_available() -> bool {
    let p = handshake(
        Opts {
            ktls: true,
            ..Default::default()
        },
        Opts::default(),
    );
    let k = ktls_bits(&p.server);
    k.0 || k.1
}

fn skip_without_ktls(name: &str) -> bool {
    if ktls_available() {
        return false;
    }
    eprintln!("SKIP {name}: kernel TLS not active on this host (Linux: `modprobe tls`)");
    true
}

/// A12 (observed, pinned on FreeBSD): TLS 1.3 KeyUpdate, one-sided KTLS, both
/// kinds, KTLS end as receiver and as sender. Without KTLS: works everywhere.
/// With KTLS on FreeBSD: fails ("no suitable record layer"), because FreeBSD
/// KTLS sets keys once per direction (ktls(4)) — if it ever passes, revisit K4.
/// With KTLS elsewhere (e.g. Linux, whose rekey support depends on the kernel
/// version): recorded, not asserted.
#[test]
fn a12_key_update_with_ktls() {
    let ktls = ktls_available();
    if !ktls {
        eprintln!("A12: kernel TLS not active on this host; only the userland half runs");
    }
    let mut results = Vec::new();
    for server_ktls in if ktls { vec![false, true] } else { vec![false] } {
        for server_updates in [false, true] {
            for (kname, kind) in [
                ("not_requested", SSL_KEY_UPDATE_NOT_REQUESTED),
                ("requested", SSL_KEY_UPDATE_REQUESTED),
            ] {
                let label = format!(
                    "server_ktls={server_ktls} updater={} kind={kname}",
                    if server_updates { "server" } else { "client" }
                );
                eprintln!("A12 {label}");
                let r = key_update_rounds(server_ktls, server_updates, kind, 10);
                eprintln!(
                    "A12 {label}: {}",
                    match &r {
                        Ok(()) => "ok".to_string(),
                        Err(e) => format!("FAIL {e}"),
                    }
                );
                results.push((label, r));
            }
        }
    }
    for (label, r) in &results {
        if label.contains("server_ktls=true") {
            if cfg!(target_os = "freebsd") {
                let e = r.as_ref().expect_err(&format!(
                    "{label}: KeyUpdate worked with KTLS — K4 may be lifted"
                ));
                assert!(e.contains("no suitable record layer"), "{label}: {e}");
            } else {
                eprintln!("A12 (not FreeBSD, recorded only) {label}: {r:?}");
            }
        } else {
            assert!(r.is_ok(), "{label}: {r:?}");
        }
    }
}

/// msg callback: at ServerHello (sent by a server, received by a client) the
/// version is final; a TLS 1.3 session then drops SSL_OP_ENABLE_KTLS before
/// any key is installed (OpenSSL consults the option at key installation).
extern "C" fn gate_ktls_to_tls12(
    _write_p: libc::c_int,
    _version: libc::c_int,
    content_type: libc::c_int,
    buf: *const libc::c_void,
    len: libc::size_t,
    ssl: *mut ffi::SSL,
    _arg: *mut libc::c_void,
) {
    const SSL3_RT_HANDSHAKE: libc::c_int = 22;
    const SERVER_HELLO: u8 = 2;
    unsafe {
        if content_type == SSL3_RT_HANDSHAKE
            && len > 0
            && *(buf as *const u8) == SERVER_HELLO
            && ffi::SSL_version(ssl) == ffi::TLS1_3_VERSION
        {
            SSL_clear_options(ssl, SSL_OP_ENABLE_KTLS);
        }
    }
}

type MsgCb = extern "C" fn(
    libc::c_int,
    libc::c_int,
    libc::c_int,
    *const libc::c_void,
    libc::size_t,
    *mut ffi::SSL,
    *mut libc::c_void,
);

extern "C" {
    fn SSL_set_msg_callback(ssl: *mut ffi::SSL, cb: Option<MsgCb>);
    fn SSL_clear_options(ssl: *mut ffi::SSL, op: u64) -> u64;
}

/// A13 (feasibility): a msg callback can keep KTLS for TLS 1.2 only. With
/// the gate, a TLS 1.3 session ends up without KTLS (so KeyUpdate works) and a
/// TLS 1.2 session still gets KTLS.
#[test]
fn a13_ktls_gated_to_tls12() {
    if skip_without_ktls("a13") {
        return;
    }
    for tls12 in [false, true] {
        let (ss, cs) = tcp_pair();
        let o = Opts {
            ktls: true,
            tls12,
            ..Default::default()
        };
        let server = socket_ssl(&server_ctx(o), &ss);
        unsafe { SSL_set_msg_callback(server.as_ptr(), Some(gate_ktls_to_tls12)) };
        let client = socket_ssl(
            &client_ctx(Opts {
                tls12,
                ..Default::default()
            }),
            &cs,
        );
        let t = std::thread::spawn(move || {
            let mut server = server;
            server.set_accept_state();
            assert_eq!(unsafe { ffi::SSL_do_handshake(server.as_ptr()) }, 1);
            server
        });
        let mut client = client;
        client.set_connect_state();
        assert_eq!(unsafe { ffi::SSL_do_handshake(client.as_ptr()) }, 1);
        let server = t.join().unwrap();
        let bits = ktls_bits(&server);
        eprintln!("A13 tls12={tls12}: server KTLS (tx, rx) = {bits:?}");
        if tls12 {
            assert_eq!(bits, (true, true), "TLS 1.2 lost KTLS");
        } else {
            assert_eq!(bits, (false, false), "TLS 1.3 still got KTLS");
            // and the KeyUpdate that kills KTLS sessions now works
            // keep both sockets alive until the end of this block (a `..` pattern would drop them here)
            let (_ss, _cs) = (ss, cs);
            let t = std::thread::spawn(move || {
                assert_eq!(
                    unsafe { SSL_key_update(client.as_ptr(), SSL_KEY_UPDATE_REQUESTED) },
                    1
                );
                assert_eq!(write_ex(&client, b"post-update"), (1, 11));
                read_exact(&client, 2)
            });
            assert_eq!(read_exact(&server, 11), b"post-update");
            assert_eq!(write_ex(&server, b"ok"), (1, 2));
            assert_eq!(t.join().unwrap(), b"ok");
        }
    }
}

/// Server-side msg callback: once the client's Finished has been received in
/// TLS 1.3, the server's TX application keys are already installed (KTLS) but
/// its RX application keys are not yet — clearing the option here keeps RX in
/// userland ("TX-only KTLS", the original Netflix shape).
extern "C" fn ktls_tx_only_server(
    write_p: libc::c_int,
    _version: libc::c_int,
    content_type: libc::c_int,
    buf: *const libc::c_void,
    len: libc::size_t,
    ssl: *mut ffi::SSL,
    _arg: *mut libc::c_void,
) {
    const SSL3_RT_HANDSHAKE: libc::c_int = 22;
    const FINISHED: u8 = 20;
    unsafe {
        if write_p == 0
            && content_type == SSL3_RT_HANDSHAKE
            && len > 0
            && *(buf as *const u8) == FINISHED
            && ffi::SSL_version(ssl) == ffi::TLS1_3_VERSION
        {
            SSL_clear_options(ssl, SSL_OP_ENABLE_KTLS);
        }
    }
}

/// A14 (feasibility): TX-only KTLS on a TLS 1.3 server; which KeyUpdates survive.
#[test]
fn a14_ktls_tx_only_server() {
    if skip_without_ktls("a14") {
        return;
    }
    for (kname, kind) in [
        ("not_requested", SSL_KEY_UPDATE_NOT_REQUESTED),
        ("requested", SSL_KEY_UPDATE_REQUESTED),
    ] {
        let (ss, cs) = tcp_pair();
        for s in [&ss, &cs] {
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        }
        let server = socket_ssl(
            &server_ctx(Opts {
                ktls: true,
                ..Default::default()
            }),
            &ss,
        );
        unsafe { SSL_set_msg_callback(server.as_ptr(), Some(ktls_tx_only_server)) };
        let client = socket_ssl(&client_ctx(Opts::default()), &cs);
        let t = std::thread::spawn(move || {
            let mut server = server;
            server.set_accept_state();
            assert_eq!(unsafe { ffi::SSL_do_handshake(server.as_ptr()) }, 1);
            server
        });
        let mut client = client;
        client.set_connect_state();
        assert_eq!(unsafe { ffi::SSL_do_handshake(client.as_ptr()) }, 1);
        let server = t.join().unwrap();
        let bits = ktls_bits(&server);
        // bulk server→client through kernel TX, then a client KeyUpdate, then both ways again
        let big = vec![0x5Au8; 1 << 20];
        let c = std::thread::spawn(move || -> Result<(), String> {
            let _cs = cs;
            let got = read_exact(&client, 1 << 20);
            if got.iter().any(|&b| b != 0x5A) {
                return Err("bulk corrupted".into());
            }
            if unsafe { SSL_key_update(client.as_ptr(), kind) } != 1 {
                return Err("SSL_key_update".into());
            }
            let (r, _) = write_ex(&client, b"after-update");
            if r != 1 {
                return Err(format!(
                    "client write: {}",
                    openssl::error::ErrorStack::get()
                ));
            }
            let mut b = [0u8; 2];
            let (r, n) = read_ex(&client, &mut b);
            if (r, n) != (1, 2) {
                return Err(format!(
                    "client read: err {} {}",
                    get_error(&client, r),
                    openssl::error::ErrorStack::get()
                ));
            }
            Ok(())
        });
        assert_eq!(write_ex(&server, &big), (1, big.len()));
        let mut buf = [0u8; 64];
        let (r, n) = read_ex(&server, &mut buf);
        let server_side = if r == 1 {
            let w = write_ex(&server, b"ok");
            format!(
                "read {:?}, reply {:?}",
                String::from_utf8_lossy(&buf[..n]),
                w
            )
        } else {
            let e = format!(
                "read failed: err {} {}",
                get_error(&server, r),
                openssl::error::ErrorStack::get()
            );
            let _ = ss.shutdown(std::net::Shutdown::Both);
            e
        };
        let client_side = c.join().unwrap();
        let bits_after = ktls_bits(&server);
        eprintln!("A14 {kname}: KTLS (tx,rx) after handshake {bits:?}, after update {bits_after:?}; server: {server_side}; client: {client_side:?}");
        assert_eq!(
            bits,
            (true, false),
            "TX-only gating did not produce (tx, !rx)"
        );
    }
}
