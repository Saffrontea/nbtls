// SPDX-License-Identifier: MIT
//! Binding tests: nbtls TlsStream (server, tokio) against userland OpenSSL (client, thread).
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::Poll;

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVerifyMode};
use openssl::x509::{X509Builder, X509NameBuilder};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

fn server_ssl() -> Ssl {
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", "localhost").unwrap();
    let n = n.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&n).unwrap();
    b.set_issuer_name(&n).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    let mut c = SslContext::builder(SslMethod::tls_server()).unwrap();
    c.set_private_key(&key).unwrap();
    c.set_certificate(&b.build()).unwrap();
    Ssl::new(&c.build()).unwrap()
}

fn client(port: u16) -> SslStream<std::net::TcpStream> {
    let mut c = SslContext::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut s = SslStream::new(Ssl::new(&c.build()).unwrap(), sock).unwrap();
    s.connect().unwrap();
    s
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2654435761).wrapping_add(seed) >> 11) as u8)
        .collect()
}

async fn echo_roundtrip(ktls: nbtls::Ktls) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let data = pattern(1 << 20, 1);
    let d2 = data.clone();
    let peer = std::thread::spawn(move || {
        let mut s = client(port);
        s.write_all(&d2).unwrap();
        let mut back = vec![0u8; d2.len()];
        s.read_exact(&mut back).unwrap();
        assert!(back == d2, "echo differs");
        s.shutdown().unwrap();
    });
    let (tcp, _) = l.accept().await.unwrap();
    let mut t = nbtls::TlsStream::accept(server_ssl(), tcp, ktls)
        .await
        .unwrap();
    // G1/G2: OpenSSL 3.5's defaults on both ends agree on X25519MLKEM768
    assert_eq!(t.group(), Some(4588));
    assert_eq!(
        t.group().and_then(nbtls::group_name),
        Some("X25519MLKEM768")
    );
    if ktls == nbtls::Ktls::Full && cfg!(target_os = "freebsd") {
        assert_eq!(t.ktls(), "tx+rx");
    }
    if ktls == nbtls::Ktls::Tls12 {
        assert_eq!(t.version(), "TLSv1.3");
        assert_eq!(
            t.ktls(),
            "off",
            "TLS 1.3 must stay in userland with Ktls::Tls12"
        );
    }
    let mut got = vec![0u8; data.len()];
    t.read_exact(&mut got).await.unwrap();
    assert!(got == data);
    t.write_all(&got).await.unwrap();
    t.flush().await.unwrap();
    let mut rest = Vec::new();
    t.read_to_end(&mut rest).await.unwrap(); // close_notify → Ok(0)
    assert!(rest.is_empty());
    peer.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_userland() {
    echo_roundtrip(nbtls::Ktls::Off).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_ktls_tls12_mode_on_tls13() {
    echo_roundtrip(nbtls::Ktls::Tls12).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_ktls_full_experimental() {
    echo_roundtrip(nbtls::Ktls::Full).await;
}

/// O3 in the adapter: after Pending, the caller offers *different* bytes each
/// time. The peer must receive exactly the bytes the adapter reported as
/// accepted, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn o3_new_buffer_after_pending() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let peer = std::thread::spawn(move || {
        let mut s = client(port);
        std::thread::sleep(std::time::Duration::from_millis(300)); // let the server block first
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        let expected = rx.recv().unwrap();
        assert_eq!(all.len(), expected.len());
        assert!(all == expected, "stream differs from the accepted bytes");
    });
    let (tcp, _) = l.accept().await.unwrap();
    let small: libc::c_int = 4096;
    unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&small as *const libc::c_int).cast(),
            4,
        )
    };
    let mut t = nbtls::TlsStream::accept(server_ssl(), tcp, nbtls::Ktls::Off)
        .await
        .unwrap();
    let mut accepted = Vec::new();
    let (mut seed, mut pendings) = (0u32, 0);
    while accepted.len() < (1 << 20) {
        let offer = pattern(100_000, seed); // a different buffer every attempt
        let r =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut t).poll_write(cx, &offer))).await;
        match r {
            Poll::Ready(Ok(n)) => accepted.extend_from_slice(&offer[..n]),
            Poll::Ready(Err(e)) => panic!("write: {e}"),
            Poll::Pending => {
                pendings += 1;
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        }
        seed += 1;
    }
    t.flush().await.unwrap();
    t.shutdown().await.unwrap();
    tx.send(accepted).unwrap();
    peer.join().unwrap();
    eprintln!("o3: {pendings} Pending results while offering changing buffers");
    assert!(pendings > 0, "never blocked: test did not exercise O3");
}
