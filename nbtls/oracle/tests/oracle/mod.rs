// SPDX-License-Identifier: BSD-2-Clause
//! Shared parts of the oracle tests: the group table, rustls configuration
//! (aws-lc-rs provider, real webpki verification), the nbtls side's OpenSSL
//! configuration, and how each side reports what it negotiated.
#![allow(dead_code)]

use std::ffi::{c_char, CStr};
use std::sync::Arc;

use foreign_types::ForeignTypeRef;
use openssl::ssl::{SslContext, SslContextBuilder, SslMethod, SslRef, SslVerifyMode, SslVersion};
use openssl::x509::store::X509StoreBuilder;
use openssl_sys as ffi;
use rustls::crypto::aws_lc_rs as al;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;

use super::common::Chain;

/// One key exchange group, as OpenSSL names it and as rustls implements it.
#[derive(Clone, Copy)]
pub struct Group {
    pub ossl: &'static str,
    pub rl: &'static dyn SupportedKxGroup,
}

/// Every TLS 1.3 group both implementations have: the post-quantum hybrids,
/// pure ML-KEM, and X25519 as the classical control.
pub fn groups() -> Vec<Group> {
    use al::kx_group as k;
    vec![
        Group {
            ossl: "X25519MLKEM768",
            rl: k::X25519MLKEM768,
        },
        Group {
            ossl: "SecP256r1MLKEM768",
            rl: k::SECP256R1MLKEM768,
        },
        Group {
            ossl: "SecP384r1MLKEM1024",
            rl: k::SECP384R1MLKEM1024,
        },
        Group {
            ossl: "MLKEM768",
            rl: k::MLKEM768,
        },
        Group {
            ossl: "MLKEM1024",
            rl: k::MLKEM1024,
        },
        Group {
            ossl: "X25519",
            rl: k::X25519,
        },
    ]
}

/// Certificate keys, leaf and CA alike (CA signs with the same algorithm).
pub const SIGS: [&str; 4] = ["EC", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// aws-lc-rs provider restricted to `kx` (in this order).
pub fn provider(kx: &[&'static dyn SupportedKxGroup]) -> CryptoProvider {
    let mut p = al::default_provider();
    p.kx_groups = kx.to_vec();
    p
}

/// The chain as rustls takes it: leaf then CA, and the leaf's key (PKCS#8
/// as OpenSSL writes it; aws-lc must read it).
pub fn rl_chain(c: &Chain) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certs = vec![
        CertificateDer::from(c.leaf.to_der().unwrap()),
        CertificateDer::from(c.ca.to_der().unwrap()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        c.key.private_key_to_pkcs8().unwrap(),
    ));
    (certs, key)
}

/// A root store holding `c`'s CA.
pub fn rl_roots(c: &Chain) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from(c.ca.to_der().unwrap())).unwrap();
    Arc::new(r)
}

/// rustls verifying a server chain under `c`'s CA for "localhost" (webpki,
/// aws-lc signatures: ML-DSA verified by the oracle, not by OpenSSL).
pub fn rl_server_verifier(
    c: &Chain,
    p: &Arc<CryptoProvider>,
) -> Arc<dyn rustls::client::danger::ServerCertVerifier> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(rl_roots(c), p.clone())
        .build()
        .unwrap()
}

/// rustls requiring and verifying a client chain under `c`'s CA.
pub fn rl_client_verifier(
    c: &Chain,
    p: &Arc<CryptoProvider>,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    rustls::server::WebPkiClientVerifier::builder_with_provider(rl_roots(c), p.clone())
        .build()
        .unwrap()
}

/// The nbtls side's context: TLS 1.3 only, `groups` ("": the default), presenting `own`, and
/// verifying the peer under `trust`'s CA (servers require a client
/// certificate). `edit` adjusts the rest (ALPN, suites).
pub fn nb_ctx(
    server: bool,
    groups: &str,
    own: &Chain,
    trust: &Chain,
    edit: impl FnOnce(&mut SslContextBuilder),
) -> SslContext {
    let mut b = SslContext::builder(if server {
        SslMethod::tls_server()
    } else {
        SslMethod::tls_client()
    })
    .unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    if !groups.is_empty() {
        b.set_groups_list(groups).unwrap(); // "" = OpenSSL's default list
    }
    own.install(&mut b);
    let mut st = X509StoreBuilder::new().unwrap();
    st.add_cert(trust.ca.clone()).unwrap();
    b.set_cert_store(st.build());
    b.set_verify(if server {
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
    } else {
        SslVerifyMode::PEER
    });
    edit(&mut b);
    b.build()
}

/// For a client SSL: check the server's name too.
pub fn nb_expect_host(ssl: &mut openssl::ssl::SslRef) {
    ssl.param_mut().set_host("localhost").unwrap();
}

extern "C" {
    fn SSL_get0_group_name(s: *mut ffi::SSL) -> *const c_char;
}

/// The group the nbtls side's OpenSSL negotiated (read-only query, O4).
pub fn nb_group(ssl: &SslRef) -> Option<String> {
    let p = unsafe { SSL_get0_group_name(ssl.as_ptr()) };
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

/// G1/G2 seen from the oracle: nbtls's codepoint is the oracle's, and the
/// name nbtls gives for it is the oracle's name (IANA spelling, case aside).
pub fn check_codepoint(id: u16, g: &Group, what: &str) {
    assert_eq!(id, u16::from(g.rl.name()), "{what}: nbtls's codepoint");
    let p = unsafe { nbtls_conformance::sys::nbtls_group_name(id) };
    assert!(!p.is_null(), "{what}: no name for {id}");
    let n = unsafe { CStr::from_ptr(p) }.to_str().unwrap();
    assert!(
        n.eq_ignore_ascii_case(&format!("{:?}", g.rl.name())),
        "{what}: name {n} vs oracle {:?}",
        g.rl.name()
    );
}

/// OpenSSL's name and the rustls group are the same group.
pub fn same(nb: &str, g: &Group) -> bool {
    nb.eq_ignore_ascii_case(g.ossl)
}

/// The peer certificate verified on the nbtls side (X509_V_OK, present).
pub fn nb_peer_verified(ssl: &SslRef) -> bool {
    ssl.peer_certificate().is_some() && ssl.verify_result() == openssl::x509::X509VerifyResult::OK
}
