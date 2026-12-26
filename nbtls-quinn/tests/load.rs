// SPDX-License-Identifier: MIT
//! Throughput and load of quinn on nbtls-quinn, with quinn's rustls provider
//! (aws-lc-rs) as the reference. Not run by default; one at a time:
//!   cargo test --release --test load -- --ignored --nocapture --test-threads 1
//! Knobs: NBTLS_LOAD_BYTES (bulk), NBTLS_LOAD_CONNS (concurrent connections).
//! Every test checks its plan against the host's mbuf limits first and exits if
//! the kernel's mbuf zones pass half full (tests/guard).
#![cfg(target_os = "freebsd")] // the guard reads FreeBSD's mbuf zones
mod guard;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{AlpnError, SslContext, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509Builder, X509NameBuilder, X509};

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn cert() -> (PKey<Private>, X509) {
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
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&b.x509v3_context(None, None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (key, b.build())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Impl {
    Nbtls,
    Rustls,
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    // large windows so that the bulk test measures crypto + quinn, not flow control
    t.stream_receive_window((32u32 << 20).into());
    t.receive_window((64u32 << 20).into());
    t.send_window(64 << 20);
    t.max_concurrent_uni_streams(16u32.into());
    Arc::new(t)
}

/// Server UDP receive buffer: the default (net.inet.udp.recvspace, 42 KiB on
/// FreeBSD) holds ~30 Initials, so a burst of handshakes is dropped and retried
/// on PTO backoff (seconds), whatever the TLS stack. A client endpoint receives
/// far less at once. Over loopback a datagram sits only in the receiver's
/// buffer (UDP has no send queue), so the receive buffers bound the mbufs held.
const SERVER_RCVBUF: usize = 4 << 20;
const CLIENT_RCVBUF: usize = 1 << 20;

fn udp(rcvbuf: usize) -> UdpSocket {
    use std::os::fd::AsRawFd;
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    let size = rcvbuf as libc::c_int;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let r = unsafe {
            libc::setsockopt(
                u.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0, "setsockopt");
    }
    u
}

fn server(which: Impl, key: &PKey<Private>, cert: &X509, suite: &str) -> quinn::Endpoint {
    let mut cfg = match which {
        Impl::Nbtls => {
            let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
            b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            b.set_ciphersuites(suite).unwrap();
            b.set_private_key(key).unwrap();
            b.set_certificate(cert).unwrap();
            b.set_alpn_select_callback(|_, client| {
                openssl::ssl::select_next_proto(b"\x02h3", client).ok_or(AlpnError::NOACK)
            });
            nbtls_quinn::server_config(b.build()).unwrap()
        }
        Impl::Rustls => {
            let der =
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.private_key_to_pkcs8().unwrap().into());
            let mut c = rustls::ServerConfig::builder_with_provider(peer_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.to_der().unwrap().into()], der)
                .unwrap();
            c.alpn_protocols = vec![b"h3".to_vec()];
            c.max_early_data_size = 0;
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(c).unwrap(),
            ))
        }
    };
    cfg.transport_config(transport());
    let ep_cfg = match which {
        Impl::Nbtls => nbtls_quinn::endpoint_config(),
        Impl::Rustls => quinn::EndpointConfig::default(),
    };
    quinn::Endpoint::new(
        ep_cfg,
        Some(cfg),
        udp(SERVER_RCVBUF),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

fn client(which: Impl, trust: &X509) -> quinn::Endpoint {
    let mut cfg = match which {
        Impl::Nbtls => {
            let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
            b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            b.cert_store_mut().add_cert(trust.clone()).unwrap();
            b.set_verify(SslVerifyMode::PEER);
            b.set_alpn_protos(b"\x02h3").unwrap();
            nbtls_quinn::client_config(b.build()).unwrap()
        }
        Impl::Rustls => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(trust.to_der().unwrap().into()).unwrap();
            let mut c = rustls::ClientConfig::builder_with_provider(peer_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            c.alpn_protocols = vec![b"h3".to_vec()];
            quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(c).unwrap(),
            ))
        }
    };
    cfg.transport_config(transport());
    let ep_cfg = match which {
        Impl::Nbtls => nbtls_quinn::endpoint_config(),
        Impl::Rustls => quinn::EndpointConfig::default(),
    };
    let mut ep = quinn::Endpoint::new(
        ep_cfg,
        None,
        udp(CLIENT_RCVBUF),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    ep.set_default_client_config(cfg);
    ep
}

/// user + system CPU seconds of the whole process
fn cpu() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

fn rss_kib() -> i64 {
    // current resident size (getrusage's ru_maxrss only ever grows)
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// One connection, one uni stream client → server. Both ends in this process,
/// so the CPU figure covers sender and receiver (crypto both ways).
#[test]
#[ignore]
fn load_quinn_bulk() {
    let bytes = env("NBTLS_LOAD_BYTES", 256 << 20);
    guard::budget("quinn bulk", (SERVER_RCVBUF + CLIENT_RCVBUF) as u64);
    let _w = guard::watch();
    let (key, cert) = cert();
    rt().block_on(async {
        for suite in ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"] {
            for (s_impl, c_impl) in [(Impl::Nbtls, Impl::Nbtls), (Impl::Rustls, Impl::Rustls)] {
                if s_impl == Impl::Rustls && suite != "TLS_AES_128_GCM_SHA256" {
                    continue; // rustls picks its own preference; compare on AES-128 only
                }
                let s = server(s_impl, &key, &cert, suite);
                let addr: SocketAddr = s.local_addr().unwrap();
                let srv = tokio::spawn(async move {
                    let conn = s.accept().await.unwrap().await.unwrap();
                    let mut r = conn.accept_uni().await.unwrap();
                    let mut got = 0usize;
                    let mut buf = vec![0u8; 1 << 20];
                    while let Some(n) = r.read(&mut buf).await.unwrap() {
                        got += n;
                    }
                    conn.close(0u32.into(), b"");
                    got
                });
                let c = client(c_impl, &cert);
                let conn = c.connect(addr, "localhost").unwrap().await.unwrap();
                let chunk = vec![0x5au8; 1 << 20];
                let (t, c0) = (Instant::now(), cpu());
                let mut w = conn.open_uni().await.unwrap();
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(chunk.len());
                    w.write_all(&chunk[..n]).await.unwrap();
                    left -= n;
                }
                w.finish().unwrap();
                let got = srv.await.unwrap();
                let (el, used) = (t.elapsed(), cpu() - c0);
                assert_eq!(got, bytes);
                let stats = conn.stats();
                println!(
                    "{:<7} {suite:<30} {:>6.0} MB/s  cpu {:.2}s = {:.1} ms/MB (send+recv)  lost {} pkts",
                    format!("{s_impl:?}"),
                    bytes as f64 / el.as_secs_f64() / 1e6,
                    used,
                    used * 1e3 / (bytes as f64 / 1e6),
                    stats.path.lost_packets
                );
                c.wait_idle().await;
            }
        }
    });
}

/// N connections at once to one nbtls server endpoint, each a small bi-stream
/// echo; then all closed. Handshake rate, failures (must be 0), memory.
#[test]
#[ignore]
fn load_quinn_concurrent() {
    let conns = env("NBTLS_LOAD_CONNS", 500);
    // 8 client endpoints; live connections' stream buffers are in userland
    guard::budget(
        "quinn concurrent",
        (SERVER_RCVBUF + 8 * CLIENT_RCVBUF) as u64,
    );
    let _w = guard::watch();
    let (key, cert) = cert();
    rt().block_on(async {
        let only = std::env::var("NBTLS_LOAD_IMPL").ok();
        for (s_impl, c_impl) in [(Impl::Nbtls, Impl::Nbtls), (Impl::Rustls, Impl::Rustls)] {
            if only.as_deref().is_some_and(|o| !format!("{s_impl:?}").eq_ignore_ascii_case(o)) {
                continue;
            }
            let s = server(s_impl, &key, &cert, "TLS_AES_128_GCM_SHA256");
            let addr: SocketAddr = s.local_addr().unwrap();
            let s2 = s.clone();
            let srv = tokio::spawn(async move {
                while let Some(inc) = s2.accept().await {
                    tokio::spawn(async move {
                        let Ok(conn) = inc.await else { return };
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let data = recv.read_to_end(1 << 20).await.unwrap();
                            send.write_all(&data).await.unwrap();
                            send.finish().unwrap();
                        }
                    });
                }
            });
            // a few client endpoints, like many hosts behind one proxy
            let clients: Vec<quinn::Endpoint> = (0..8).map(|_| client(c_impl, &cert)).collect();
            let rss0 = rss_kib();
            let (t, c0) = (Instant::now(), cpu());
            let tasks: Vec<_> = (0..conns)
                .map(|i| {
                    let c = clients[i % clients.len()].clone();
                    tokio::spawn(async move {
                        let t0 = Instant::now();
                        let conn = c.connect(addr, "localhost")?.await?;
                        let hs = t0.elapsed();
                        let (mut send, mut recv) = conn.open_bi().await?;
                        send.write_all(&[7u8; 4096]).await?;
                        send.finish()?;
                        let back = recv.read_to_end(1 << 20).await?;
                        if back.len() != 4096 {
                            return Err::<_, Box<dyn std::error::Error + Send + Sync>>("short echo".into());
                        }
                        Ok((hs, conn))
                    })
                })
                .collect();
            let (mut hs, mut live, mut failed) = (vec![], vec![], 0);
            for task in tasks {
                match tokio::time::timeout(Duration::from_secs(60), task).await.expect("stuck").unwrap() {
                    Ok((h, conn)) => {
                        hs.push(h);
                        live.push(conn);
                    }
                    Err(e) => {
                        failed += 1;
                        if failed <= 5 {
                            eprintln!("client: {e}");
                        }
                    }
                }
            }
            let (el, used) = (t.elapsed(), cpu() - c0);
            hs.sort();
            let p = |q: f64| hs[((hs.len() as f64 - 1.0) * q) as usize];
            println!(
                "{s_impl:?}: {conns} concurrent: {el:?}, {:.0} conn/s, cpu {:.0} µs/conn (both ends), handshake p50 {:?} p99 {:?} max {:?}, failed {failed}, RSS +{} KiB live",
                conns as f64 / el.as_secs_f64(),
                used * 1e6 / conns as f64,
                p(0.5),
                p(0.99),
                p(1.0),
                rss_kib() - rss0
            );
            for c in &live {
                c.close(0u32.into(), b"");
            }
            drop(live);
            for c in &clients {
                c.wait_idle().await;
            }
            s.close(0u32.into(), b"");
            srv.abort();
            assert_eq!(failed, 0);
        }
    });
}

/// rustls' aws-lc-rs provider, explicitly (rustls is only the independent
/// test peer; its default groups include X25519MLKEM768).
fn peer_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
