// SPDX-License-Identifier: MIT
//! What TlsStream relies on in tokio's readiness (no TLS here): after a call
//! that saw EAGAIN, readiness must be cleared so that an event which arrived
//! *after* that call survives. Each test forces the same interleaving: the
//! syscall sees EAGAIN, the peer writes, another worker's driver records the
//! event, then readiness is cleared.
//! - cleared after the failed call (`try_io(|| Err(WouldBlock))`, TlsStream
//!   before the fix): the event is lost, and a byte sits unread while the
//!   wait never returns (edge-triggered kqueue sends no second event);
//! - cleared by `try_io` around the call itself (TlsStream now): kept.
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::TcpStream;

async fn pair() -> (TcpStream, std::net::TcpStream) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (b, _) = l.accept().unwrap();
    // settle: whatever readiness the connect produced is consumed and cleared
    let mut x = [0u8; 1];
    assert_eq!(
        a.try_read(&mut x).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    (a, b)
}

/// read(2) on the raw fd, as nbtls does; true = EAGAIN.
fn eagain(a: &TcpStream) -> bool {
    let mut x = [0u8; 1];
    let r = unsafe { libc::read(a.as_raw_fd(), x.as_mut_ptr().cast(), 1) };
    r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}

fn queued(a: &TcpStream) -> usize {
    let mut n: libc::c_int = 0;
    assert_eq!(
        unsafe { libc::ioctl(a.as_raw_fd(), libc::FIONREAD, &mut n) },
        0
    );
    n as usize
}

/// Peer writes; wait long enough for the other worker's driver to record it.
fn arrive(b: &mut std::net::TcpStream) {
    b.write_all(b"x").unwrap();
    std::thread::sleep(Duration::from_millis(100));
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn clear_after_the_call_loses_the_event() {
    rt().block_on(async {
        let (a, mut b) = pair().await;
        assert!(eagain(&a));
        arrive(&mut b);
        let _ = a.try_io(Interest::READABLE, || Err::<(), _>(io::ErrorKind::WouldBlock.into()));
        let woke = tokio::time::timeout(Duration::from_millis(500), a.readable()).await.is_ok();
        assert_eq!(queued(&a), 1, "the byte is in the socket");
        assert!(!woke, "expected the lost wakeup this pattern has (if tokio changed, the fix is moot, not wrong)");
    });
}

#[test]
fn clear_around_the_call_keeps_the_event() {
    rt().block_on(async {
        let (a, mut b) = pair().await;
        // readiness is not set after pair(): try_io would not run the call
        // at all, so do as TlsStream does: try first, then the retried call
        // inside try_io once readiness is set. Here: set it by an event that
        // is then consumed, so try_io runs the call with a fresh tick.
        b.write_all(b"y").unwrap();
        a.readable().await.unwrap();
        let mut x = [0u8; 1];
        let mut ran = false;
        let _ = a.try_io(Interest::READABLE, || {
            ran = true;
            assert_eq!(
                unsafe { libc::read(a.as_raw_fd(), x.as_mut_ptr().cast(), 1) },
                1
            ); // consumes "y"
            assert!(eagain(&a)); // the call that saw EAGAIN
            arrive(&mut b); // event recorded by the other worker, newer tick
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        assert!(ran);
        let woke = tokio::time::timeout(Duration::from_millis(500), a.readable())
            .await
            .is_ok();
        assert_eq!(queued(&a), 1);
        assert!(
            woke,
            "the event that arrived after EAGAIN must survive the clear"
        );
    });
}
