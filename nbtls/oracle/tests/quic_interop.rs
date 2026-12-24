// SPDX-License-Identifier: BSD-2-Clause
//! CONTRACT-quic.md against an independent implementation: rustls's QUIC
//! module (its own TLS 1.3, key schedule and packet protection, aws-lc crypto)
//! as the peer. Every CRYPTO flight travels in a packet sealed and
//! header-protected by one implementation and opened by the other, so a key,
//! nonce, AAD or mask that differs anywhere fails the handshake. nbtls is used
//! through nbtls_quic.h only. Built only against a -Dquic library.
#![cfg(nbtls_quic)]
#![allow(non_camel_case_types)]

#[path = "../../conformance/tests/common/mod.rs"]
mod common;
mod oracle;

extern crate nbtls_conformance; // links libnbtls.a

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void};
use std::sync::Arc;

use foreign_types::ForeignType;
use openssl::ssl::{AlpnError, Ssl, SslContext, SslMethod, SslVerifyMode, SslVersion};
use rustls::crypto::aws_lc_rs as rr;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::quic::{self, DirectionalKeys, KeyChange, Keys, PacketKey, Secrets, Space, Version};

// ---- nbtls_quic.h (hand-written from the header) -------------------------------

#[repr(C)]
struct nbtls_quic {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct KeyInfo {
    suite: u16,
    level: u32,
    direction: u32,
    generation: u32,
    tag_len: u32,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

#[repr(C)]
#[derive(Debug, Default)]
struct InitialInfo {
    packet_len: usize,
    payload_off: usize,
    payload_len: usize,
    pn: u64,
    pn_len: usize,
}

const OK: c_int = 0;
const WANT_DATA: c_int = 1;
const ERROR: c_int = 2;
const AUTH_FAILED: c_int = 4;
const SERVER: c_int = 0;
const CLIENT: c_int = 1;
const INITIAL: u32 = 0;
const HANDSHAKE: u32 = 2;
const APPLICATION: u32 = 3;
const READ: u32 = 0;
const WRITE: u32 = 1;
const V1: u32 = 1;

extern "C" {
    fn nbtls_quic_new(ssl: *mut c_void, role: c_int, flags: u32) -> *mut nbtls_quic;
    fn nbtls_quic_free(q: *mut nbtls_quic);
    fn nbtls_quic_set_transport_params(q: *mut nbtls_quic, p: *const u8, len: usize) -> c_int;
    fn nbtls_quic_set_initial(
        q: *mut nbtls_quic,
        version: u32,
        dcid: *const u8,
        len: usize,
        tx: *mut u64,
        rx: *mut u64,
    ) -> c_int;
    fn nbtls_quic_provide(q: *mut nbtls_quic, level: u32, buf: *const u8, len: usize) -> c_int;
    fn nbtls_quic_handshake(q: *mut nbtls_quic) -> c_int;
    fn nbtls_quic_take_key(q: *mut nbtls_quic, id: *mut u64) -> c_int;
    fn nbtls_quic_take_crypto(
        q: *mut nbtls_quic,
        level: *mut u32,
        buf: *mut u8,
        len: usize,
        out_n: *mut usize,
    ) -> c_int;
    fn nbtls_quic_peer_transport_params(
        q: *mut nbtls_quic,
        buf: *mut u8,
        len: usize,
        out_n: *mut usize,
    ) -> c_int;
    fn nbtls_quic_alert(q: *const nbtls_quic) -> c_int;
    fn nbtls_quic_group(q: *const nbtls_quic) -> u16;
    fn nbtls_quic_last_error(q: *const nbtls_quic, buf: *mut c_char, len: usize) -> usize;
    fn nbtls_quic_seal(
        q: *mut nbtls_quic,
        id: u64,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        payload: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> c_int;
    fn nbtls_quic_open(
        q: *mut nbtls_quic,
        id: u64,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        buf: *mut u8,
        len: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn nbtls_quic_hp_mask(q: *mut nbtls_quic, id: u64, sample: *const u8, mask: *mut u8) -> c_int;
    fn nbtls_quic_get_key_info(q: *mut nbtls_quic, id: u64, info: *mut KeyInfo) -> c_int;
    fn nbtls_quic_key_update(q: *mut nbtls_quic, id: u64, next: *mut u64) -> c_int;
    fn nbtls_quic_initial_open(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pkt: *mut u8,
        len: usize,
        out: *mut InitialInfo,
    ) -> c_int;
    fn nbtls_quic_initial_seal(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        payload: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> c_int;
    fn nbtls_quic_initial_open_payload(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pn: u64,
        hdr: *const u8,
        hdr_len: usize,
        buf: *mut u8,
        len: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn nbtls_quic_initial_hp_mask(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        sample: *const u8,
        mask: *mut u8,
    ) -> c_int;
}

const DCID: &[u8] = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
const ALPN: &[u8] = b"h3";

// ---- packet protection, behind one interface for both implementations -----------

/// One direction's protection: seal + header protection, or open + removal.
trait Prot {
    fn seal(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>);
    /// payload = ciphertext || tag; false = not authentic
    fn open(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) -> bool;
    /// XOR the header-protection mask for `sample` into `first` (short-header
    /// bits) and the 4 packet-number bytes
    fn hp(&self, sample: &[u8], first: &mut u8, pn: &mut [u8], protect: bool);
}

struct Nb {
    q: *mut nbtls_quic,
    id: u64,
}

impl Prot for Nb {
    fn seal(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) {
        let mut tag = [0u8; 16];
        let r = unsafe {
            nbtls_quic_seal(
                self.q,
                self.id,
                pn,
                hdr.as_ptr(),
                hdr.len(),
                payload.as_mut_ptr(),
                payload.len(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(r, OK, "nbtls seal");
        payload.extend_from_slice(&tag);
    }
    fn open(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) -> bool {
        let mut n = 0;
        match unsafe {
            nbtls_quic_open(
                self.q,
                self.id,
                pn,
                hdr.as_ptr(),
                hdr.len(),
                payload.as_mut_ptr(),
                payload.len(),
                &mut n,
            )
        } {
            OK => {
                payload.truncate(n);
                true
            }
            AUTH_FAILED => false,
            e => panic!("nbtls open: {e}"),
        }
    }
    fn hp(&self, sample: &[u8], first: &mut u8, pn: &mut [u8], _protect: bool) {
        let mut m = [0u8; 5];
        assert_eq!(
            unsafe { nbtls_quic_hp_mask(self.q, self.id, sample.as_ptr(), m.as_mut_ptr()) },
            OK
        );
        *first ^= m[0] & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
        for (b, x) in pn.iter_mut().zip(&m[1..]) {
            *b ^= x;
        }
    }
}

struct Rl<'a> {
    packet: &'a dyn PacketKey,
    header: &'a dyn quic::HeaderProtectionKey,
}

impl Prot for Rl<'_> {
    fn seal(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) {
        let tag = self
            .packet
            .encrypt_in_place(pn, hdr, &mut payload[..])
            .expect("rustls seal");
        payload.extend_from_slice(tag.as_ref());
    }
    fn open(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) -> bool {
        match self.packet.decrypt_in_place(pn, hdr, &mut payload[..]) {
            Ok(p) => {
                let n = p.len();
                payload.truncate(n);
                true
            }
            Err(_) => false,
        }
    }
    fn hp(&self, sample: &[u8], first: &mut u8, pn: &mut [u8], protect: bool) {
        let r = if protect {
            self.header.encrypt_in_place(sample, first, pn)
        } else {
            self.header.decrypt_in_place(sample, first, pn)
        };
        r.expect("rustls header protection");
    }
}

fn rl(k: &DirectionalKeys) -> Rl<'_> {
    Rl {
        packet: k.packet.as_ref(),
        header: k.header.as_ref(),
    }
}

/// Synthetic short-header packet: [first, level, pn(4)] || ciphertext || tag.
/// Real packet layout is the caller's business (nbtls does not parse it); what
/// matters here is that seal/open and the mask agree across implementations.
fn protect(p: &dyn Prot, level: u32, pn: u64, data: &[u8]) -> Vec<u8> {
    let mut hdr = vec![0x43, level as u8];
    hdr.extend_from_slice(&(pn as u32).to_be_bytes());
    let mut body = data.to_vec();
    p.seal(pn, &hdr, &mut body);
    let mut pkt = hdr;
    pkt.extend_from_slice(&body);
    let sample: Vec<u8> = pkt[6..22].to_vec();
    let (first, rest) = pkt.split_at_mut(1);
    p.hp(&sample, &mut first[0], &mut rest[1..5], true);
    pkt
}

/// None = not authentic.
fn unprotect(p: &dyn Prot, pkt: &[u8]) -> Option<(u64, Vec<u8>)> {
    let mut pkt = pkt.to_vec();
    let sample: Vec<u8> = pkt[6..22].to_vec();
    {
        let (first, rest) = pkt.split_at_mut(1);
        p.hp(&sample, &mut first[0], &mut rest[1..5], false);
    }
    if pkt[0] != 0x43 {
        return None; // the mask did not match: other keys (a correct key failing here fails the caller's expect)
    }
    let pn = u32::from_be_bytes(pkt[2..6].try_into().unwrap()) as u64;
    let hdr = pkt[..6].to_vec();
    let mut body = pkt[6..].to_vec();
    p.open(pn, &hdr, &mut body).then_some((pn, body))
}

// ---- rustls configuration --------------------------------------------------------

/// All of aws-lc-rs's TLS 1.3 suites and its default groups: rustls's QUIC
/// needs AES-128-GCM for Initial packets, so the suite under test is chosen by
/// restricting the nbtls side.
fn provider(_suite: u16) -> rustls::crypto::CryptoProvider {
    rr::default_provider()
}

/// Accepts exactly the expected certificate, but checks the TLS 1.3
/// CertificateVerify signature for real.
#[derive(Debug)]
struct PinnedCert {
    der: Vec<u8>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.der.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unexpected certificate".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 in QUIC".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn rustls_client(suite: u16, server_cert_der: Vec<u8>) -> quic::Connection {
    let p = provider(suite);
    let algs = p.signature_verification_algorithms;
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCert {
            der: server_cert_der,
            algs,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    let name = ServerName::try_from("localhost").unwrap();
    quic::ClientConnection::new(
        Arc::new(cfg),
        Version::V1,
        name,
        b"rustls-client-tp".to_vec(),
    )
    .unwrap()
    .into()
}

fn rustls_server(suite: u16) -> quic::Connection {
    let (key, cert) = common::cert();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.private_key_to_pkcs8().unwrap(),
    ));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider(suite)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.to_der().unwrap())], key)
        .unwrap();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    quic::ServerConnection::new(Arc::new(cfg), Version::V1, b"rustls-server-tp".to_vec())
        .unwrap()
        .into()
}

fn initial_suite() -> quic::Suite {
    rr::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap()
}

fn suite_name(suite: u16) -> &'static str {
    match suite {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        _ => "TLS_CHACHA20_POLY1305_SHA256",
    }
}

// ---- the nbtls endpoint -------------------------------------------------------------

struct NbEnd {
    q: *mut nbtls_quic,
    _ssl: Ssl,
    keys: Vec<(u64, KeyInfo)>,
    /// packets received, waiting for their read key
    inbox: VecDeque<(u32, Vec<u8>)>,
    pn: [u64; 4],
    result: c_int,
    server_cert_der: Vec<u8>,
}

impl Drop for NbEnd {
    fn drop(&mut self) {
        unsafe { nbtls_quic_free(self.q) };
    }
}

fn nb_alpn(server: bool, b: &mut openssl::ssl::SslContextBuilder) {
    if server {
        b.set_alpn_select_callback(|_, client| {
            openssl::ssl::select_next_proto(b"\x02h3", client).ok_or(AlpnError::NOACK)
        });
    } else {
        b.set_alpn_protos(b"\x02h3").unwrap();
    }
}

impl NbEnd {
    fn new(server: bool, suite: u16) -> NbEnd {
        let (key, cert) = common::cert();
        let der = cert.to_der().unwrap();
        let mut b = SslContext::builder(if server {
            SslMethod::tls_server()
        } else {
            SslMethod::tls_client()
        })
        .unwrap();
        b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_ciphersuites(suite_name(suite)).unwrap();
        if server {
            b.set_private_key(&key).unwrap();
            b.set_certificate(&cert).unwrap();
        } else {
            b.set_verify(SslVerifyMode::NONE); // the rustls server's throwaway cert
        }
        nb_alpn(server, &mut b);
        NbEnd::from_ssl(server, Ssl::new(&b.build()).unwrap(), der)
    }

    fn from_ssl(server: bool, ssl: Ssl, der: Vec<u8>) -> NbEnd {
        let q =
            unsafe { nbtls_quic_new(ssl.as_ptr().cast(), if server { SERVER } else { CLIENT }, 0) };
        assert!(!q.is_null());
        let tp: &[u8] = if server {
            b"nbtls-server-tp"
        } else {
            b"nbtls-client-tp"
        };
        assert_eq!(
            unsafe { nbtls_quic_set_transport_params(q, tp.as_ptr(), tp.len()) },
            OK
        );
        let (mut tx, mut rx) = (0, 0);
        assert_eq!(
            unsafe { nbtls_quic_set_initial(q, V1, DCID.as_ptr(), DCID.len(), &mut tx, &mut rx) },
            OK
        );
        let mut e = NbEnd {
            q,
            _ssl: ssl,
            keys: vec![],
            inbox: VecDeque::new(),
            pn: [0; 4],
            result: WANT_DATA,
            server_cert_der: der,
        };
        for id in [tx, rx] {
            let i = e.info(id);
            e.keys.push((id, i));
        }
        e
    }

    fn info(&self, id: u64) -> KeyInfo {
        let mut i = KeyInfo::default();
        assert_eq!(unsafe { nbtls_quic_get_key_info(self.q, id, &mut i) }, OK);
        i
    }

    fn key(&self, level: u32, dir: u32) -> Option<u64> {
        self.keys
            .iter()
            .rev()
            .find(|(_, i)| i.level == level && i.direction == dir)
            .map(|k| k.0)
    }

    fn prot(&self, level: u32, dir: u32) -> Nb {
        Nb {
            q: self.q,
            id: self.key(level, dir).unwrap(),
        }
    }

    fn err(&self) -> String {
        let mut b = [0 as c_char; 256];
        let n = unsafe { nbtls_quic_last_error(self.q, b.as_mut_ptr(), b.len()) };
        String::from_utf8_lossy(&b[..n].iter().map(|&c| c as u8).collect::<Vec<_>>()).into_owned()
    }

    /// Open what can be opened (in order), provide it, drive, then send what
    /// nbtls produced, each flight in a packet under its level's write key.
    fn step(&mut self, out: &mut VecDeque<(u32, Vec<u8>)>) {
        loop {
            let mut fed = false;
            while let Some((level, pkt)) = self.inbox.front() {
                let Some(id) = self.key(*level, READ) else {
                    break;
                };
                let (_, data) = unprotect(&Nb { q: self.q, id }, pkt).unwrap_or_else(|| {
                    panic!("nbtls could not open a rustls packet at level {level}")
                });
                let level = *level;
                match unsafe { nbtls_quic_provide(self.q, level, data.as_ptr(), data.len()) } {
                    OK => {}
                    e => panic!("provide at {level}: {e}"),
                }
                self.inbox.pop_front();
                fed = true;
            }
            self.result = unsafe { nbtls_quic_handshake(self.q) };
            loop {
                let mut id = 0;
                assert_eq!(unsafe { nbtls_quic_take_key(self.q, &mut id) }, OK);
                if id == 0 {
                    break;
                }
                let i = self.info(id);
                self.keys.push((id, i));
            }
            loop {
                let mut level = 99;
                let mut buf = vec![0u8; 1100];
                let mut n = 0;
                assert_eq!(
                    unsafe {
                        nbtls_quic_take_crypto(
                            self.q,
                            &mut level,
                            buf.as_mut_ptr(),
                            buf.len(),
                            &mut n,
                        )
                    },
                    OK
                );
                if n == 0 {
                    break;
                }
                let pn = self.pn[level as usize];
                self.pn[level as usize] += 1;
                out.push_back((
                    level,
                    protect(&self.prot(level, WRITE), level, pn, &buf[..n]),
                ));
            }
            if self.result == ERROR || !fed {
                return;
            }
        }
    }

    fn peer_tp(&self) -> Vec<u8> {
        let mut b = [0u8; 128];
        let mut n = 0;
        assert_eq!(
            unsafe { nbtls_quic_peer_transport_params(self.q, b.as_mut_ptr(), b.len(), &mut n) },
            OK
        );
        b[..n].to_vec()
    }
}

// ---- the rustls endpoint -----------------------------------------------------------

struct RlEnd {
    conn: quic::Connection,
    initial: Keys,
    hs: Option<Keys>,
    app: Option<Keys>,
    next: Option<Secrets>,
    wlevel: u32,
    inbox: VecDeque<(u32, Vec<u8>)>,
    pn: [u64; 4],
}

impl RlEnd {
    fn new(conn: quic::Connection) -> RlEnd {
        let side = if matches!(conn, quic::Connection::Client(_)) {
            rustls::Side::Client
        } else {
            rustls::Side::Server
        };
        let initial = initial_suite().keys(DCID, side, Version::V1);
        RlEnd {
            conn,
            initial,
            hs: None,
            app: None,
            next: None,
            wlevel: INITIAL,
            inbox: VecDeque::new(),
            pn: [0; 4],
        }
    }

    fn keys(&self, level: u32) -> Option<&Keys> {
        match level {
            INITIAL => Some(&self.initial),
            HANDSHAKE => self.hs.as_ref(),
            APPLICATION => self.app.as_ref(),
            _ => None,
        }
    }

    fn step(&mut self, out: &mut VecDeque<(u32, Vec<u8>)>) -> Result<(), rustls::Error> {
        while let Some((level, pkt)) = self.inbox.front() {
            let Some(k) = self.keys(*level) else { break };
            let (_, data) = unprotect(&rl(&k.remote), pkt).unwrap_or_else(|| {
                panic!("rustls could not open an nbtls packet at level {level}")
            });
            let space = match *level {
                INITIAL => Space::Initial,
                HANDSHAKE => Space::Handshake,
                _ => Space::ApplicationData,
            };
            self.inbox.pop_front();
            self.conn.read_hs_in_space(&data, space)?;
        }
        loop {
            let mut buf = Vec::new();
            let kc = self.conn.write_hs(&mut buf);
            if !buf.is_empty() {
                let level = self.wlevel;
                for chunk in buf.chunks(1100) {
                    let pn = self.pn[level as usize];
                    self.pn[level as usize] += 1;
                    let k = self.keys(level).unwrap();
                    out.push_back((level, protect(&rl(&k.local), level, pn, chunk)));
                }
            }
            match kc {
                None => return Ok(()),
                Some(KeyChange::Handshake { keys }) => {
                    self.hs = Some(keys);
                    self.wlevel = HANDSHAKE;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.app = Some(keys);
                    self.next = Some(next);
                    self.wlevel = APPLICATION;
                }
            }
        }
    }
}

/// Run the handshake to completion, moving protected packets both ways.
fn handshaking(c: &quic::Connection) -> bool {
    match c {
        quic::Connection::Client(c) => c.is_handshaking(),
        quic::Connection::Server(s) => s.is_handshaking(),
    }
}

fn handshake(nb: &mut NbEnd, rl: &mut RlEnd, nb_is_client: bool) {
    let mut to_rl = VecDeque::new();
    let mut to_nb = VecDeque::new();
    for round in 0..32 {
        if nb_is_client || round > 0 {
            nb.step(&mut to_rl);
        }
        assert_ne!(nb.result, ERROR, "nbtls: {} (alert {})", nb.err(), unsafe {
            nbtls_quic_alert(nb.q)
        });
        rl.inbox.extend(to_rl.drain(..));
        if let Err(e) = rl.step(&mut to_nb) {
            panic!("rustls: {e:?}; nbtls: {}", nb.err());
        }
        nb.inbox.extend(to_nb.drain(..));
        if nb.result == OK && !handshaking(&rl.conn) {
            // post-handshake messages (tickets) until both sides are quiet
            for _ in 0..4 {
                nb.step(&mut to_rl);
                assert_eq!(nb.result, OK, "post-handshake: {}", nb.err());
                rl.inbox.extend(to_rl.drain(..));
                rl.step(&mut to_nb).unwrap();
                nb.inbox.extend(to_nb.drain(..));
                if nb.inbox.is_empty() && rl.inbox.is_empty() {
                    return;
                }
            }
            panic!("post-handshake traffic did not settle");
        }
    }
    panic!(
        "handshake did not finish: nbtls {} rustls handshaking {}",
        nb.result,
        handshaking(&rl.conn)
    );
}

/// 1-RTT both ways, a forged packet refused on both sides, then `rounds` key
/// updates initiated by either side.
fn application_data(nb: &NbEnd, rl: &mut RlEnd, rounds: u32) {
    let app = rl.app.as_ref().unwrap();
    let (nw, nr) = (
        nb.key(APPLICATION, WRITE).unwrap(),
        nb.key(APPLICATION, READ).unwrap(),
    );
    let exchange = |nw: u64, nr: u64, rlw: &dyn PacketKey, rlr: &dyn PacketKey, pn: u64| {
        let a = Rl {
            packet: rlr,
            header: app.remote.header.as_ref(),
        };
        let b = Rl {
            packet: rlw,
            header: app.local.header.as_ref(),
        };
        let p = protect(&Nb { q: nb.q, id: nw }, APPLICATION, pn, b"from nbtls");
        assert_eq!(
            unprotect(&a, &p).expect("rustls opens nbtls 1-RTT").1,
            b"from nbtls"
        );
        let mut forged = p.clone();
        *forged.last_mut().unwrap() ^= 1; // the tag: outside the HP sample
        assert!(
            unprotect(&a, &forged).is_none(),
            "rustls refuses a forged nbtls packet"
        );
        let p = protect(&b, APPLICATION, pn, b"from rustls");
        assert_eq!(
            unprotect(&Nb { q: nb.q, id: nr }, &p)
                .expect("nbtls opens rustls 1-RTT")
                .1,
            b"from rustls"
        );
        let mut forged = p.clone();
        *forged.last_mut().unwrap() ^= 1; // the tag: outside the HP sample
        assert!(
            unprotect(&Nb { q: nb.q, id: nr }, &forged).is_none(),
            "nbtls refuses a forged rustls packet"
        );
    };
    exchange(
        nw,
        nr,
        app.local.packet.as_ref(),
        app.remote.packet.as_ref(),
        1,
    );
    // QK5: generation g on both sides; header protection stays (RFC 9001 §6)
    let (mut nw, mut nr) = (nw, nr);
    let next = rl.next.as_mut().unwrap();
    for g in 1..=rounds {
        let (mut w2, mut r2) = (0, 0);
        assert_eq!(unsafe { nbtls_quic_key_update(nb.q, nw, &mut w2) }, OK);
        assert_eq!(unsafe { nbtls_quic_key_update(nb.q, nr, &mut r2) }, OK);
        assert_eq!(nb.info(w2).generation, g);
        let set = next.next_packet_keys();
        exchange(
            w2,
            r2,
            set.local.as_ref(),
            set.remote.as_ref(),
            100 + g as u64,
        );
        (nw, nr) = (w2, r2);
    }
}

fn check_keys(nb: &NbEnd, suite: u16) {
    for (_, i) in &nb.keys {
        let want = if i.level == INITIAL { 0x1301 } else { suite };
        assert_eq!(i.suite, want, "QX1: level {} suite", i.level);
        assert_ne!(i.level, 1, "QS6: no 0-RTT keys");
    }
    for level in [INITIAL, HANDSHAKE, APPLICATION] {
        assert!(
            nb.key(level, READ).is_some() && nb.key(level, WRITE).is_some(),
            "level {level} keys"
        );
    }
}

const SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

// -----------------------------------------------------------------------------------

/// nbtls client ↔ rustls server, each suite: handshake over cross-protected
/// packets, ALPN and transport parameters both ways, tickets after the
/// handshake (QS4), 1-RTT and three key updates (QK2, QK5).
#[test]
fn interop_nbtls_client_rustls_server() {
    for suite in SUITES {
        let mut nb = NbEnd::new(false, suite);
        let mut rl = RlEnd::new(rustls_server(suite));
        handshake(&mut nb, &mut rl, true);
        check_keys(&nb, suite);
        assert_eq!(nb.peer_tp(), b"rustls-server-tp");
        assert_eq!(
            rl.conn.quic_transport_parameters(),
            Some(&b"nbtls-client-tp"[..])
        );
        assert_eq!(nb._ssl.selected_alpn_protocol(), Some(ALPN));
        application_data(&nb, &mut rl, 3);
    }
}

/// rustls client ↔ nbtls server, each suite; the rustls client checks the
/// CertificateVerify signature and receives nbtls's session tickets.
#[test]
fn interop_rustls_client_nbtls_server() {
    for suite in SUITES {
        let mut nb = NbEnd::new(true, suite);
        let mut rl = RlEnd::new(rustls_client(suite, nb.server_cert_der.clone()));
        handshake(&mut nb, &mut rl, false);
        check_keys(&nb, suite);
        assert_eq!(nb.peer_tp(), b"rustls-client-tp");
        assert_eq!(
            rl.conn.quic_transport_parameters(),
            Some(&b"nbtls-server-tp"[..])
        );
        assert_eq!(nb._ssl.selected_alpn_protocol(), Some(ALPN));
        let quic::Connection::Client(c) = &rl.conn else {
            unreachable!()
        };
        assert!(
            c.tls13_tickets_received() >= 1,
            "QS4: nbtls server's tickets reach the client"
        );
        application_data(&nb, &mut rl, 3);
    }
}

/// A rustls client trusting a different certificate refuses the nbtls server:
/// nbtls reports the alert, nothing hangs.
#[test]
fn interop_wrong_certificate_fails_cleanly() {
    let mut nb = NbEnd::new(true, 0x1301);
    let (_, other) = common::cert();
    let mut rl = RlEnd::new(rustls_client(0x1301, other.to_der().unwrap()));
    let mut to_rl = VecDeque::new();
    let mut to_nb = VecDeque::new();
    let mut failed = None;
    for _ in 0..8 {
        if let Err(e) = rl.step(&mut to_nb) {
            failed = Some(e);
            break;
        }
        nb.inbox.extend(to_nb.drain(..));
        nb.step(&mut to_rl);
        rl.inbox.extend(to_rl.drain(..));
    }
    assert!(failed.is_some(), "rustls accepted the wrong certificate");
    assert!(rl.conn.alert().is_some());
}

// ---- real Initial packets (RFC 9000 §17.2.2) ---------------------------------------

fn varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        _ => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
    }
}

/// A v1 Initial: CRYPTO frame with `crypto`, PADDING to 1200 bytes, pn on 4
/// bytes, sealed and header-protected by `p`.
fn initial_packet(p: &dyn Prot, dcid: &[u8], pn: u32, crypto: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x06];
    varint(0, &mut payload);
    varint(crypto.len() as u64, &mut payload);
    payload.extend_from_slice(crypto);
    let mut hdr = vec![0xc3];
    hdr.extend_from_slice(&V1.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(0); // scid
    varint(0, &mut hdr); // token
    let fixed = hdr.len() + 2 + 4 + 16;
    if fixed + payload.len() < 1200 {
        payload.resize(1200 - fixed, 0); // PADDING
    }
    varint((4 + payload.len() + 16) as u64, &mut hdr);
    assert_eq!(hdr.len() + 4 + payload.len() + 16 >= 1200, true);
    let pn_off = hdr.len();
    hdr.extend_from_slice(&pn.to_be_bytes());
    p.seal(pn as u64, &hdr, &mut payload);
    let mut pkt = hdr;
    pkt.extend_from_slice(&payload);
    let sample: Vec<u8> = pkt[pn_off + 4..pn_off + 20].to_vec();
    let (first, rest) = pkt.split_at_mut(1);
    p.hp(
        &sample,
        &mut first[0],
        &mut rest[pn_off - 1..pn_off + 3],
        true,
    );
    pkt
}

fn crypto_frame(payload: &[u8]) -> &[u8] {
    assert_eq!(payload[0], 0x06, "CRYPTO frame");
    let mut i = 1;
    let rd = |i: &mut usize| -> usize {
        let len = 1 << (payload[*i] >> 6);
        let mut v = (payload[*i] & 0x3f) as usize;
        for k in 1..len {
            v = v << 8 | payload[*i + k] as usize;
        }
        *i += len;
        v
    };
    assert_eq!(rd(&mut i), 0, "offset 0");
    let n = rd(&mut i);
    &payload[i..i + n]
}

/// QK6: nbtls_quic_initial_open on Initials built and protected by rustls —
/// the client's first (DCID taken from the packet) and the server's reply.
#[test]
fn initial_open_on_rustls_packets() {
    let (_, cert) = common::cert();
    let mut c = RlEnd::new(rustls_client(0x1301, cert.to_der().unwrap()));
    let mut ch = Vec::new();
    assert!(c.conn.write_hs(&mut ch).is_none());
    let mut pkt = initial_packet(&rl(&c.initial.local), DCID, 7, &ch);
    let mut info = InitialInfo::default();
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                V1,
                std::ptr::null(),
                0,
                CLIENT,
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut info,
            )
        },
        OK
    );
    assert_eq!((info.packet_len, info.pn, info.pn_len), (pkt.len(), 7, 4));
    assert_eq!(
        crypto_frame(&pkt[info.payload_off..info.payload_off + info.payload_len]),
        &ch[..]
    );

    // a forged client Initial
    let mut forged = initial_packet(&rl(&c.initial.local), DCID, 8, &ch);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                V1,
                std::ptr::null(),
                0,
                CLIENT,
                forged.as_mut_ptr(),
                forged.len(),
                &mut info,
            )
        },
        AUTH_FAILED
    );

    // the server's Initial (ServerHello), opened with the DCID the client chose
    let mut s = RlEnd::new(rustls_server(0x1301));
    s.conn.read_hs_in_space(&ch, Space::Initial).unwrap();
    let mut sh = Vec::new();
    let kc = s.conn.write_hs(&mut sh);
    assert!(matches!(kc, Some(KeyChange::Handshake { .. })));
    let mut pkt = initial_packet(&rl(&s.initial.local), DCID, 0, &sh);
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                V1,
                DCID.as_ptr(),
                DCID.len(),
                SERVER,
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut info,
            )
        },
        OK
    );
    assert_eq!(
        crypto_frame(&pkt[info.payload_off..info.payload_off + info.payload_len]),
        &sh[..]
    );
    // sender role matters: the client's keys do not open the server's packet
    let mut pkt = initial_packet(&rl(&s.initial.local), DCID, 1, &sh);
    assert_eq!(
        unsafe {
            nbtls_quic_initial_open(
                V1,
                DCID.as_ptr(),
                DCID.len(),
                CLIENT,
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut info,
            )
        },
        AUTH_FAILED
    );
}

// ---- QK7: Initial protection without a qsession ------------------------------------

/// Standalone Initial keys for (dcid, sender).
struct NbInitial<'a> {
    dcid: &'a [u8],
    sender: c_int,
}

impl Prot for NbInitial<'_> {
    fn seal(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) {
        let mut tag = [0u8; 16];
        let r = unsafe {
            nbtls_quic_initial_seal(
                V1,
                self.dcid.as_ptr(),
                self.dcid.len(),
                self.sender,
                pn,
                hdr.as_ptr(),
                hdr.len(),
                payload.as_mut_ptr(),
                payload.len(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(r, OK, "initial_seal");
        payload.extend_from_slice(&tag);
    }
    fn open(&self, pn: u64, hdr: &[u8], payload: &mut Vec<u8>) -> bool {
        let mut n = 0;
        match unsafe {
            nbtls_quic_initial_open_payload(
                V1,
                self.dcid.as_ptr(),
                self.dcid.len(),
                self.sender,
                pn,
                hdr.as_ptr(),
                hdr.len(),
                payload.as_mut_ptr(),
                payload.len(),
                &mut n,
            )
        } {
            OK => {
                payload.truncate(n);
                true
            }
            AUTH_FAILED => false,
            e => panic!("initial_open_payload: {e}"),
        }
    }
    fn hp(&self, sample: &[u8], first: &mut u8, pn: &mut [u8], _protect: bool) {
        let mut m = [0u8; 5];
        assert_eq!(
            unsafe {
                nbtls_quic_initial_hp_mask(
                    V1,
                    self.dcid.as_ptr(),
                    self.dcid.len(),
                    self.sender,
                    sample.as_ptr(),
                    m.as_mut_ptr(),
                )
            },
            OK
        );
        *first ^= m[0] & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
        for (b, x) in pn.iter_mut().zip(&m[1..]) {
            *b ^= x;
        }
    }
}

/// QK7 against rustls's Initial keys, both senders, DCID lengths 0..=20, both
/// directions of every pair; equal to the qsession's Initial keys; MISUSE on bad
/// arguments.
#[test]
fn qk7_standalone_initial_vs_rustls() {
    let suite = initial_suite();
    for len in 0..=20usize {
        let dcid: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37) ^ 0x5c).collect();
        for (sender, side, peer) in [
            (CLIENT, rustls::Side::Client, rustls::Side::Server),
            (SERVER, rustls::Side::Server, rustls::Side::Client),
        ] {
            let nb = NbInitial {
                dcid: &dcid,
                sender,
            };
            let own = suite.keys(&dcid, side, Version::V1); // the sender's: local seals
            let recv = suite.keys(&dcid, peer, Version::V1); // the receiver's: remote opens
            let pn = 1000 + len as u64;
            let p = protect(&nb, INITIAL, pn, b"nbtls standalone Initial");
            assert_eq!(
                unprotect(&rl(&recv.remote), &p).expect("rustls opens").1,
                b"nbtls standalone Initial",
                "dcid len {len} sender {sender}"
            );
            let p = protect(&rl(&own.local), INITIAL, pn, b"rustls Initial");
            assert_eq!(
                unprotect(&nb, &p).expect("nbtls opens").1,
                b"rustls Initial"
            );
            let mut forged = p.clone();
            *forged.last_mut().unwrap() ^= 1;
            assert!(unprotect(&nb, &forged).is_none());
            // a different DCID gives different keys (the test would not see a DCID-blind implementation otherwise)
            let other: Vec<u8> = dcid
                .iter()
                .map(|b| b ^ 1)
                .chain(std::iter::once(9))
                .take(len.max(1))
                .collect();
            assert!(
                unprotect(
                    &NbInitial {
                        dcid: &other,
                        sender
                    },
                    &p
                )
                .is_none(),
                "dcid len {len}: keys ignore the DCID"
            );
        }
    }
    // identical to the qsession's Initial keys (client write = client sender)
    let c = NbEnd::new(false, 0x1301);
    let mut a = b"same bytes".to_vec();
    let mut b = a.clone();
    Nb {
        q: c.q,
        id: c.key(INITIAL, WRITE).unwrap(),
    }
    .seal(5, b"hdr", &mut a);
    NbInitial {
        dcid: DCID,
        sender: CLIENT,
    }
    .seal(5, b"hdr", &mut b);
    assert_eq!(a, b, "QK7 = set_initial");
    // MISUSE
    let mut tag = [0u8; 16];
    let mut pl = [0u8; 4];
    let big = [0u8; 21];
    for (v, d, dl, snd) in [
        (V1, big.as_ptr(), 21, CLIENT),
        (V1, std::ptr::null(), 4, CLIENT),
        (2, DCID.as_ptr(), 8, CLIENT),
        (V1, DCID.as_ptr(), 8, 7),
    ] {
        assert_eq!(
            unsafe {
                nbtls_quic_initial_seal(
                    v,
                    d,
                    dl,
                    snd,
                    0,
                    std::ptr::null(),
                    0,
                    pl.as_mut_ptr(),
                    pl.len(),
                    tag.as_mut_ptr(),
                )
            },
            3
        );
        let mut n = 0;
        let mut buf = [0u8; 20];
        assert_eq!(
            unsafe {
                nbtls_quic_initial_open_payload(
                    v,
                    d,
                    dl,
                    snd,
                    0,
                    std::ptr::null(),
                    0,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut n,
                )
            },
            3
        );
        let mut m = [0u8; 5];
        assert_eq!(
            unsafe {
                nbtls_quic_initial_hp_mask(v, d, dl, snd, [0u8; 16].as_ptr(), m.as_mut_ptr())
            },
            3
        );
    }
}

// ---- post-quantum groups and certificates against the oracle ----------------------

fn rl_view(c: &quic::Connection) -> (Option<String>, Option<rustls::HandshakeKind>, usize) {
    let v = |g: Option<&'static dyn rustls::crypto::SupportedKxGroup>| {
        g.map(|g| format!("{:?}", g.name()))
    };
    match c {
        quic::Connection::Client(c) => (
            v(c.negotiated_key_exchange_group()),
            c.handshake_kind(),
            c.peer_certificates().map_or(0, |p| p.len()),
        ),
        quic::Connection::Server(s) => (
            v(s.negotiated_key_exchange_group()),
            s.handshake_kind(),
            s.peer_certificates().map_or(0, |p| p.len()),
        ),
    }
}

/// One QUIC connection, mutual authentication: nbtls with `nb_groups` and a
/// `sig` chain, the oracle with `rl_groups` and its own `sig` chain, each
/// verifying the other's under its CA.
fn pq_case(
    nb_server: bool,
    nb_groups: &str,
    rl_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    sig: &'static str,
    want: &oracle::Group,
    want_kind: rustls::HandshakeKind,
) {
    let what = format!(
        "QUIC nbtls {} groups {nb_groups} sig {sig}",
        if nb_server { "server" } else { "client" }
    );
    let nb_chain = common::Chain::new(sig, sig);
    let rl_chain = common::Chain::new(sig, sig);
    let ctx = oracle::nb_ctx(nb_server, nb_groups, &nb_chain, &rl_chain, |b| {
        nb_alpn(nb_server, b)
    });
    let mut ssl = Ssl::new(&ctx).unwrap();
    if !nb_server {
        oracle::nb_expect_host(&mut ssl);
    }
    let mut nb = NbEnd::from_ssl(nb_server, ssl, nb_chain.leaf.to_der().unwrap());
    let p = Arc::new(oracle::provider(&rl_groups));
    let (certs, key) = oracle::rl_chain(&rl_chain);
    let conn: quic::Connection = if nb_server {
        let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(oracle::rl_server_verifier(&nb_chain, &p))
            .with_client_auth_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        quic::ClientConnection::new(
            Arc::new(cfg),
            Version::V1,
            ServerName::try_from("localhost").unwrap(),
            b"rustls-client-tp".to_vec(),
        )
        .unwrap()
        .into()
    } else {
        let mut cfg = rustls::ServerConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(oracle::rl_client_verifier(&nb_chain, &p))
            .with_single_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        cfg.max_early_data_size = 0;
        quic::ServerConnection::new(Arc::new(cfg), Version::V1, b"rustls-server-tp".to_vec())
            .unwrap()
            .into()
    };
    let mut rl = RlEnd::new(conn);
    handshake(&mut nb, &mut rl, !nb_server);
    let (g, kind, chain) = rl_view(&rl.conn);
    assert_eq!(
        g,
        Some(format!("{:?}", want.rl.name())),
        "{what}: oracle's group"
    );
    assert!(
        oracle::nb_group(&nb._ssl).is_some_and(|n| oracle::same(&n, want)),
        "{what}: nbtls's group {:?}",
        oracle::nb_group(&nb._ssl)
    );
    oracle::check_codepoint(unsafe { nbtls_quic_group(nb.q) }, want, &what);
    assert_eq!(kind, Some(want_kind), "{what}");
    assert_eq!(chain, 2, "{what}: oracle verified leaf + CA");
    assert!(
        oracle::nb_peer_verified(&nb._ssl),
        "{what}: nbtls side verified the oracle's chain"
    );
    assert_eq!(nb._ssl.selected_alpn_protocol(), Some(ALPN));
    application_data(&nb, &mut rl, 1);
    println!("{what}: {} {:?} ok", g.unwrap(), kind.unwrap());
}

/// QX2/QX3 against the oracle: every group × every certificate key, both
/// roles, mutual authentication; every level's packets cross-protected (the
/// handshake), then 1-RTT and one key update.
#[test]
fn quic_groups_by_signatures() {
    for nb_server in [true, false] {
        for g in oracle::groups() {
            for sig in oracle::SIGS {
                pq_case(
                    nb_server,
                    g.ossl,
                    vec![g.rl],
                    sig,
                    &g,
                    rustls::HandshakeKind::Full,
                );
            }
        }
    }
}

/// Defaults on both sides agree on X25519MLKEM768; HelloRetryRequest both
/// ways (client's first share X25519, server only SecP384r1MLKEM1024).
#[test]
fn quic_defaults_and_hello_retry() {
    use rustls::crypto::aws_lc_rs::kx_group as k;
    let all = oracle::groups();
    let x = all.iter().find(|g| g.ossl == "X25519MLKEM768").unwrap();
    let p384 = all.iter().find(|g| g.ossl == "SecP384r1MLKEM1024").unwrap();
    for nb_server in [true, false] {
        pq_case(
            nb_server,
            "",
            rr::DEFAULT_KX_GROUPS.to_vec(),
            "ML-DSA-65",
            x,
            rustls::HandshakeKind::Full,
        );
    }
    pq_case(
        true,
        "SecP384r1MLKEM1024",
        vec![k::X25519, k::SECP384R1MLKEM1024],
        "ML-DSA-65",
        p384,
        rustls::HandshakeKind::FullWithHelloRetryRequest,
    );
    pq_case(
        false,
        "X25519:SecP384r1MLKEM1024",
        vec![k::SECP384R1MLKEM1024],
        "ML-DSA-65",
        p384,
        rustls::HandshakeKind::FullWithHelloRetryRequest,
    );
}
