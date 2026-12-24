// SPDX-License-Identifier: MIT
//! quinn over UDP on localhost with nbtls-quinn, against itself and against
//! quinn's own rustls provider (an independent TLS, key schedule and packet
//! protection), in both roles; with key updates, Retry, ALPN, exporters.
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{AlpnError, SslContext, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509Builder, X509NameBuilder, X509};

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

fn nb_server_ctx(key: &PKey<Private>, cert: &X509) -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_private_key(key).unwrap();
    b.set_certificate(cert).unwrap();
    b.set_alpn_select_callback(|_, client| {
        openssl::ssl::select_next_proto(b"\x02h3", client).ok_or(AlpnError::NOACK)
    });
    b.build()
}

fn nb_client_ctx(trust: &X509) -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.cert_store_mut().add_cert(trust.clone()).unwrap();
    b.set_verify(SslVerifyMode::PEER);
    b.set_alpn_protos(b"\x02h3").unwrap();
    b.build()
}

fn udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn runtime() -> Arc<dyn quinn::Runtime> {
    Arc::new(quinn::TokioRuntime)
}

#[derive(Clone, Copy, PartialEq)]
enum Impl {
    Nbtls,
    Rustls,
}

fn server(which: Impl, key: &PKey<Private>, cert: &X509) -> quinn::Endpoint {
    let cfg = match which {
        Impl::Nbtls => nbtls_quinn::server_config(nb_server_ctx(key, cert)).unwrap(),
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
    let ep_cfg = match which {
        Impl::Nbtls => nbtls_quinn::endpoint_config(),
        Impl::Rustls => quinn::EndpointConfig::default(),
    };
    quinn::Endpoint::new(ep_cfg, Some(cfg), udp(), runtime()).unwrap()
}

fn client(which: Impl, trust: &X509) -> quinn::Endpoint {
    let cfg = match which {
        Impl::Nbtls => nbtls_quinn::client_config(nb_client_ctx(trust)).unwrap(),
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
    let ep_cfg = match which {
        Impl::Nbtls => nbtls_quinn::endpoint_config(),
        Impl::Rustls => quinn::EndpointConfig::default(),
    };
    let mut ep = quinn::Endpoint::new(ep_cfg, None, udp(), runtime()).unwrap();
    ep.set_default_client_config(cfg);
    ep
}

/// Echo every bi stream; with `retry`, first make every client prove its address.
fn serve(ep: quinn::Endpoint, retry: bool) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut exported = Vec::new();
        while let Some(inc) = ep.accept().await {
            if retry && !inc.remote_address_validated() {
                inc.retry().unwrap();
                continue;
            }
            let conn = inc.await.expect("server: handshake");
            let mut ekm = [0u8; 32];
            conn.export_keying_material(&mut ekm, b"EXPORTER-test", b"ctx")
                .unwrap();
            exported = ekm.to_vec();
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let data = recv.read_to_end(64 << 20).await.expect("server: read");
                send.write_all(&data).await.expect("server: write");
                send.finish().unwrap();
                let _ = send.stopped().await;
            }
            break;
        }
        exported
    })
}

async fn echo(server_impl: Impl, client_impl: Impl, retry: bool, key_updates: usize) {
    let (key, cert) = cert();
    let s = server(server_impl, &key, &cert);
    let addr: SocketAddr = s.local_addr().unwrap();
    let srv = serve(s.clone(), retry);
    let c = client(client_impl, &cert);
    let conn = c
        .connect(addr, "localhost")
        .unwrap()
        .await
        .expect("client: handshake");

    if let Some(hd) = conn.handshake_data() {
        let proto = if let Some(d) = hd.downcast_ref::<nbtls_quinn::HandshakeData>() {
            // both sides' defaults (OpenSSL 3.5, rustls aws-lc-rs): X25519MLKEM768
            assert_eq!(d.group, Some(4588), "QG1 through handshake_data");
            d.protocol.clone()
        } else {
            hd.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
                .unwrap()
                .protocol
                .clone()
        };
        assert_eq!(proto.as_deref(), Some(&b"h3"[..]), "ALPN");
    }
    if client_impl == Impl::Nbtls {
        let id = conn.peer_identity().expect("peer identity");
        let chain = id.downcast_ref::<Vec<Vec<u8>>>().unwrap();
        assert_eq!(chain[0], cert.to_der().unwrap(), "leaf");
    }

    let data: Vec<u8> = (0..(1u32 << 20))
        .map(|i| (i.wrapping_mul(2654435761) >> 7) as u8)
        .collect();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let chunks = key_updates + 1;
    for (i, part) in data.chunks(data.len().div_ceil(chunks)).enumerate() {
        send.write_all(part).await.unwrap();
        if i < key_updates {
            tokio::time::sleep(Duration::from_millis(20)).await; // let the previous phase be acknowledged
            conn.force_key_update();
        }
    }
    send.finish().unwrap();
    let back = recv.read_to_end(64 << 20).await.unwrap();
    assert!(back == data, "echo differs ({} bytes back)", back.len());

    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, b"EXPORTER-test", b"ctx")
        .unwrap();
    conn.close(0u32.into(), b"done");
    let server_ekm = srv.await.unwrap();
    assert_eq!(
        server_ekm,
        ekm.to_vec(),
        "exporter differs between the two sides"
    );
    c.wait_idle().await;
}

fn run(f: impl std::future::Future<Output = ()>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), f)
            .await
            .expect("timed out")
    });
}

#[test]
fn nbtls_to_nbtls() {
    run(echo(Impl::Nbtls, Impl::Nbtls, false, 3));
}

#[test]
fn nbtls_to_nbtls_with_retry() {
    run(echo(Impl::Nbtls, Impl::Nbtls, true, 0));
}

/// quinn+rustls client against the nbtls server; with Retry, the rustls client
/// checks nbtls's Retry integrity tag.
#[test]
fn rustls_client_nbtls_server() {
    run(echo(Impl::Nbtls, Impl::Rustls, false, 3));
    run(echo(Impl::Nbtls, Impl::Rustls, true, 1));
}

/// nbtls client against the quinn+rustls server; with Retry, nbtls checks
/// rustls's Retry tag (is_valid_retry).
#[test]
fn nbtls_client_rustls_server() {
    run(echo(Impl::Rustls, Impl::Nbtls, false, 3));
    run(echo(Impl::Rustls, Impl::Nbtls, true, 1));
}

/// The certificate does not match the name: the nbtls client refuses.
#[test]
fn wrong_hostname_fails() {
    run(async {
        let (key, cert) = cert();
        for server_impl in [Impl::Nbtls, Impl::Rustls] {
            let s = server(server_impl, &key, &cert);
            let addr = s.local_addr().unwrap();
            let _srv = serve(s, false);
            let c = client(Impl::Nbtls, &cert);
            let r = c.connect(addr, "other.example").unwrap().await;
            assert!(r.is_err(), "connected despite a wrong hostname");
        }
    });
}

/// rustls' aws-lc-rs provider, explicitly (rustls is only the independent
/// test peer; its default groups include X25519MLKEM768).
fn peer_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
