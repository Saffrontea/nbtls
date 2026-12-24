// SPDX-License-Identifier: MIT
//! Binding tests for `nbtls::quic` (feature `quic`): the typed API maps the C
//! ABI faithfully. nbtls itself is verified by its own conformance suite.
#![cfg(feature = "quic")]

use std::collections::VecDeque;

use nbtls::quic::{self, Direction, Error, KeyId, Level, Progress, Session, Suite, Version};
use nbtls::Role;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{AlpnError, Ssl, SslContext, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::{X509Builder, X509NameBuilder};

const DCID: &[u8] = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";

fn ssl(server: bool) -> Ssl {
    let mut b = SslContext::builder(if server {
        SslMethod::tls_server()
    } else {
        SslMethod::tls_client()
    })
    .unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    if server {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut n = X509NameBuilder::new().unwrap();
        n.append_entry_by_text("CN", "localhost").unwrap();
        let n = n.build();
        let mut c = X509Builder::new().unwrap();
        c.set_version(2).unwrap();
        c.set_subject_name(&n).unwrap();
        c.set_issuer_name(&n).unwrap();
        c.set_pubkey(&key).unwrap();
        c.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        c.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        c.sign(&key, MessageDigest::sha256()).unwrap();
        b.set_private_key(&key).unwrap();
        b.set_certificate(&c.build()).unwrap();
        b.set_alpn_select_callback(|_, client| {
            openssl::ssl::select_next_proto(b"\x02h3", client).ok_or(AlpnError::NOACK)
        });
    } else {
        b.set_verify(SslVerifyMode::NONE);
        b.set_alpn_protos(b"\x02h3").unwrap();
    }
    Ssl::new(&b.build()).unwrap()
}

struct End {
    s: Session,
    keys: Vec<KeyId>,
    initial: (KeyId, KeyId),
    done: bool,
}

impl End {
    fn new(server: bool) -> End {
        let mut s = Session::new(
            ssl(server),
            if server { Role::Server } else { Role::Client },
        )
        .unwrap();
        s.set_transport_params(if server { b"server-tp" } else { b"client-tp" })
            .unwrap();
        let initial = s.set_initial(Version::V1, DCID).unwrap();
        End {
            s,
            keys: vec![],
            initial,
            done: false,
        }
    }

    fn step(&mut self, inq: &mut VecDeque<(Level, Vec<u8>)>, out: &mut VecDeque<(Level, Vec<u8>)>) {
        loop {
            let mut fed = false;
            while let Some((l, b)) = inq.front() {
                match self.s.provide(*l, b) {
                    Ok(()) => {
                        inq.pop_front();
                        fed = true;
                    }
                    Err(Error::Misuse) => break, // level not readable yet
                    Err(e) => panic!("provide: {e}"),
                }
            }
            self.done = self.s.handshake().unwrap() == Progress::Done;
            while let Some(k) = self.s.take_key().unwrap() {
                self.keys.push(k);
            }
            let mut buf = [0u8; 700];
            while let Some((l, n)) = self.s.take_crypto(&mut buf).unwrap() {
                out.push_back((l, buf[..n].to_vec()));
            }
            if !fed {
                return;
            }
        }
    }

    fn key(&mut self, level: Level, dir: Direction) -> KeyId {
        let keys = self.keys.clone();
        *keys
            .iter()
            .rev()
            .find(|&&k| {
                let i = self.s.key_info(k).unwrap();
                i.level == level && i.direction == dir
            })
            .unwrap()
    }
}

fn handshake() -> (End, End) {
    let (mut c, mut s) = (End::new(false), End::new(true));
    let (mut to_s, mut to_c) = (VecDeque::new(), VecDeque::new());
    for _ in 0..16 {
        c.step(&mut to_c, &mut to_s);
        s.step(&mut to_s, &mut to_c);
        if c.done && s.done && to_s.is_empty() {
            c.step(&mut to_c, &mut to_s); // tickets
            return (c, s);
        }
    }
    panic!(
        "handshake did not finish: {} / {}",
        c.s.last_error(),
        s.s.last_error()
    );
}

#[test]
fn handshake_keys_and_packets() {
    assert!(quic::available());
    assert_eq!(
        End::new(false).s.group(),
        None,
        "QG1: none before the handshake"
    );
    let (mut c, mut s) = handshake();
    // OpenSSL 3.5's defaults on both ends: X25519MLKEM768 (QG1, G2)
    assert_eq!((c.s.group(), s.s.group()), (Some(4588), Some(4588)));
    assert_eq!(nbtls::group_name(4588), Some("X25519MLKEM768"));
    assert_eq!(
        c.s.peer_transport_params().unwrap().as_deref(),
        Some(&b"server-tp"[..])
    );
    assert_eq!(
        s.s.peer_transport_params().unwrap().as_deref(),
        Some(&b"client-tp"[..])
    );
    assert_eq!(c.s.ssl().selected_alpn_protocol(), Some(&b"h3"[..]));

    let (cw, sr) = (
        c.key(Level::Application, Direction::Write),
        s.key(Level::Application, Direction::Read),
    );
    let info = c.s.key_info(cw).unwrap();
    assert_eq!(
        (info.level, info.direction, info.generation, info.tag_len),
        (Level::Application, Direction::Write, 0, 16)
    );
    assert!(matches!(
        info.suite,
        Suite::Aes128GcmSha256 | Suite::Aes256GcmSha384 | Suite::ChaCha20Poly1305Sha256
    ));

    let hdr = b"\x40\x01\x02\x03";
    let mut buf = b"hello".to_vec();
    let tag = c.s.seal(cw, 9, hdr, &mut buf).unwrap();
    buf.extend_from_slice(&tag);
    let mut forged = buf.clone();
    forged[0] ^= 1;
    assert_eq!(s.s.open(sr, 9, hdr, &mut forged), Err(Error::AuthFailed));
    let n = s.s.open(sr, 9, hdr, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    let sample = [7u8; 16];
    assert_eq!(
        c.s.hp_mask(cw, &sample).unwrap(),
        s.s.hp_mask(sr, &sample).unwrap()
    );

    // ids: foreign and retired ones are Misuse, not UB
    assert_eq!(s.s.key_info(cw), Err(Error::Misuse));
    let (cw1, sr1) = (c.s.key_update(cw).unwrap(), s.s.key_update(sr).unwrap());
    assert_eq!(c.s.key_info(cw1).unwrap().generation, 1);
    let mut buf = b"phase 1".to_vec();
    let tag = c.s.seal(cw1, 10, hdr, &mut buf).unwrap();
    buf.extend_from_slice(&tag);
    assert_eq!(s.s.open(sr1, 10, hdr, &mut buf).unwrap(), 7);
    c.s.retire(cw).unwrap();
    assert_eq!(c.s.seal(cw, 11, hdr, &mut [0u8; 4]), Err(Error::Misuse));
    assert_eq!(
        c.s.key_update(c.initial.0),
        Err(Error::Misuse),
        "QK5: APPLICATION only"
    );
}

#[test]
fn keys_before_crypto_and_transport_params_before_peer() {
    let mut c = End::new(false);
    assert_eq!(c.s.peer_transport_params().unwrap(), None);
    assert_eq!(c.s.handshake().unwrap(), Progress::WantData);
    let mut buf = [0u8; 4096];
    let (level, n) = c.s.take_crypto(&mut buf).unwrap().expect("ClientHello");
    assert_eq!(level, Level::Initial);
    let mut s = End::new(true);
    s.s.provide(Level::Initial, &buf[..n]).unwrap();
    assert_eq!(s.s.handshake().unwrap(), Progress::WantData);
    assert_eq!(
        s.s.take_crypto(&mut buf),
        Err(Error::Misuse),
        "QS2: keys are waiting"
    );
    while s.s.take_key().unwrap().is_some() {}
    assert!(s.s.take_crypto(&mut buf).unwrap().is_some());
}

#[test]
fn bad_input_is_an_error() {
    let mut c = End::new(false);
    assert_eq!(
        c.s.provide(Level::Application, b"x"),
        Err(Error::Misuse),
        "QS3: not the current read level"
    );
    assert_eq!(
        c.s.provide(Level::Initial, &vec![0u8; quic::MAX_PENDING_IN + 1]),
        Err(Error::BufferExceeded)
    );
    // a garbage handshake message is fatal, with an alert code
    let mut s = End::new(true);
    s.s.provide(Level::Initial, b"\x01\x00\x00\x02\xff\xff")
        .unwrap();
    match s.s.handshake() {
        Err(
            e @ Error::Fatal {
                alert: Some(50), ..
            },
        ) => assert_eq!(e.quic_error_code(), Some(0x132), "decode_error"),
        other => panic!("{other:?}"),
    }
    assert_eq!(s.s.alert(), Some(50));
}

/// A client Initial sealed through the binding, opened by `initial_open` with
/// the DCID taken from the packet; then Retry tag and verify.
#[test]
fn standalone_functions() {
    let mut c = End::new(false);
    c.s.handshake().unwrap();
    let mut ch = [0u8; 4096];
    let (_, n) = c.s.take_crypto(&mut ch).unwrap().unwrap();
    let ch = &ch[..n];

    let mut payload = vec![0x06, 0x00];
    payload.extend_from_slice(&((ch.len() as u16) | 0x4000).to_be_bytes());
    payload.extend_from_slice(ch);
    if payload.len() < 1162 {
        payload.resize(1162, 0); // PADDING to a 1200-byte datagram
    }
    let mut hdr = vec![0xc3, 0, 0, 0, 1, DCID.len() as u8];
    hdr.extend_from_slice(DCID);
    hdr.extend_from_slice(&[0, 0]); // scid len, token len
    hdr.extend_from_slice(&((4 + payload.len() + 16) as u16 | 0x4000).to_be_bytes());
    let pn_off = hdr.len();
    hdr.extend_from_slice(&3u32.to_be_bytes());
    let tag = c.s.seal(c.initial.0, 3, &hdr, &mut payload).unwrap();
    let mut pkt = hdr;
    pkt.extend_from_slice(&payload);
    pkt.extend_from_slice(&tag);
    let sample: [u8; 16] = pkt[pn_off + 4..pn_off + 20].try_into().unwrap();
    let m = c.s.hp_mask(c.initial.0, &sample).unwrap();
    pkt[0] ^= m[0] & 0x0f;
    for i in 0..4 {
        pkt[pn_off + i] ^= m[1 + i];
    }
    let mut forged = pkt.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        quic::initial_open(Version::V1, None, Role::Client, &mut forged),
        Err(Error::AuthFailed)
    );
    assert_eq!(
        quic::initial_open(Version::V1, None, Role::Client, &mut [0u8; 3]),
        Err(Error::Misuse)
    );
    let info = quic::initial_open(Version::V1, None, Role::Client, &mut pkt).unwrap();
    assert_eq!((info.packet_len, info.pn, info.pn_len), (pkt.len(), 3, 4));
    assert_eq!(
        &pkt[info.payload.start + 4..info.payload.start + 4 + ch.len()],
        ch
    );

    // QK7: the same Initial packet, protected without a session, is byte-identical
    let mut pl = b"standalone".to_vec();
    let mut pl2 = pl.clone();
    let t1 = c.s.seal(c.initial.0, 4, b"h", &mut pl).unwrap();
    let t2 = quic::initial_seal(Version::V1, DCID, Role::Client, 4, b"h", &mut pl2).unwrap();
    assert_eq!((pl.clone(), t1), (pl2, t2));
    assert_eq!(
        quic::initial_hp_mask(Version::V1, DCID, Role::Client, &sample).unwrap(),
        m
    );
    pl.extend_from_slice(&t1);
    assert_eq!(
        quic::initial_open_payload(Version::V1, DCID, Role::Client, 4, b"h", &mut pl),
        Ok(10)
    );
    assert_eq!(
        quic::initial_open_payload(Version::V1, DCID, Role::Server, 4, b"h", &mut [0u8; 20]),
        Err(Error::AuthFailed)
    );
    assert_eq!(
        quic::initial_seal(Version::V1, &[0u8; 21], Role::Client, 0, b"", &mut []),
        Err(Error::Misuse)
    );

    let retry = b"\xf0\x00\x00\x00\x01\x04abcd\x00token";
    let tag = quic::retry_tag(Version::V1, DCID, retry).unwrap();
    let mut full = retry.to_vec();
    full.extend_from_slice(&tag);
    assert_eq!(quic::retry_verify(Version::V1, DCID, &full), Ok(true));
    full[6] ^= 1;
    assert_eq!(quic::retry_verify(Version::V1, DCID, &full), Ok(false));
}

/// Observation (prints): order in which keys and CRYPTO bytes appear per side.
#[test]
#[ignore = "observation; run explicitly"]
fn key_order_probe() {
    fn one(
        name: &str,
        round: usize,
        e: &mut End,
        inq: &mut VecDeque<(Level, Vec<u8>)>,
        outq: &mut VecDeque<(Level, Vec<u8>)>,
    ) -> String {
        let before = e.keys.len();
        let sent_before = outq.len();
        let got: Vec<(Level, usize)> = inq.iter().map(|(l, b)| (*l, b.len())).collect();
        e.step(inq, outq);
        let new: Vec<String> = e.keys[before..]
            .iter()
            .copied()
            .map(|k| {
                let i = e.s.key_info(k).unwrap();
                format!("{:?}/{:?}", i.level, i.direction)
            })
            .collect();
        let sent: Vec<(Level, usize)> = outq
            .iter()
            .skip(sent_before)
            .map(|(l, b)| (*l, b.len()))
            .collect();
        format!(
            "r{round} {name}: in {got:?} -> keys {new:?} out {sent:?} done {}",
            e.done
        )
    }
    let (mut c, mut s) = (End::new(false), End::new(true));
    let (mut to_s, mut to_c) = (VecDeque::new(), VecDeque::new());
    let mut log = Vec::new();
    for round in 0..6 {
        log.push(one("client", round, &mut c, &mut to_c, &mut to_s));
        log.push(one("server", round, &mut s, &mut to_s, &mut to_c));
    }
    eprintln!("{}", log.join("\n"));
}
