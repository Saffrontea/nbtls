// SPDX-License-Identifier: BSD-2-Clause
//! QK6, `nbtls_quic_initial_open` on untrusted input: structured mutation
//! fuzzing, deterministic (fixed seed unless NBTLS_FUZZ_SEED is set; count from
//! NBTLS_FUZZ_ITERS). Genuine Initials are built and protected by rustls (an
//! independent implementation): random DCID / SCID / token lengths, packet
//! number lengths 1–4, non-minimal varint widths, coalesced bytes after the
//! packet. Then bytes are changed, cut or replaced. Checked per call:
//! - bytes outside pkt[0..len) never change (guards on both sides);
//! - result OK, AUTH_FAILED or MISUSE; MISUSE leaves pkt unchanged; info only on OK;
//! - OK iff the packet's bytes are exactly what was sealed, and then info and
//!   the plaintext equal what rustls sealed.
//!
//! The library is ReleaseSafe: an out-of-bounds access in nbtls aborts the run.
#![cfg(nbtls_quic)]

extern crate nbtls_conformance; // links libnbtls.a

use std::ffi::c_int;

use rustls::crypto::aws_lc_rs as rr;
use rustls::quic::{Keys, Version};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct InitialInfo {
    packet_len: usize,
    payload_off: usize,
    payload_len: usize,
    pn: u64,
    pn_len: usize,
}

const OK: c_int = 0;
const MISUSE: c_int = 3;
const AUTH_FAILED: c_int = 4;
const SERVER: c_int = 0;
const CLIENT: c_int = 1;
const V1: u32 = 1;

extern "C" {
    fn nbtls_quic_initial_open(
        version: u32,
        dcid: *const u8,
        dcid_len: usize,
        sender: c_int,
        pkt: *mut u8,
        len: usize,
        out: *mut InitialInfo,
    ) -> c_int;
    fn nbtls_quic_retry_verify(
        version: u32,
        odcid: *const u8,
        odcid_len: usize,
        pkt: *const u8,
        len: usize,
    ) -> c_int;
}

/// xorshift64*: reproducible without a dependency
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    /// 0..max bytes
    fn some(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }
    fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
}

/// Varint of `v` in a width that fits (RFC 9000 §16 allows non-minimal ones).
fn varint(rng: &mut Rng, v: u64, out: &mut Vec<u8>) {
    let widths: Vec<usize> = [1usize, 2, 4, 8]
        .into_iter()
        .filter(|&w| v < 1u64 << (8 * w - 2))
        .collect();
    let w = widths[rng.below(widths.len())];
    let tag = [0u8, 1, 0, 2, 0, 0, 0, 3][w - 1];
    let mut b = v.to_be_bytes()[8 - w..].to_vec();
    b[0] |= tag << 6;
    out.extend_from_slice(&b);
}

struct Case {
    buf: Vec<u8>,
    packet_len: usize,
    payload_off: usize,
    plaintext: Vec<u8>,
    pn: u64,
    pn_len: usize,
    sender: c_int,
    /// Some: passed to nbtls; None: nbtls takes the DCID from the packet
    key_dcid: Option<Vec<u8>>,
}

fn genuine(rng: &mut Rng) -> Case {
    let suite = rr::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap();
    let sender = if rng.chance(50) { CLIENT } else { SERVER };
    let hdr_dcid = rng.some(21);
    let from_packet = sender == CLIENT && rng.chance(50);
    let key_dcid = if from_packet {
        hdr_dcid.clone()
    } else {
        rng.some(21)
    };
    let side = if sender == CLIENT {
        rustls::Side::Client
    } else {
        rustls::Side::Server
    };
    let keys = Keys::initial(Version::V1, suite.suite, suite.quic, &key_dcid, side);

    let pn_len = 1 + rng.below(4);
    let pn = rng.next() & ((1u64 << (8 * pn_len)) - 1);
    let min_pt = 4usize.saturating_sub(pn_len); // the HP sample must fit
    let pt_len = min_pt + rng.below(1300);
    let plaintext = rng.bytes(pt_len);

    let mut hdr = vec![0xc0 | (pn_len as u8 - 1)];
    hdr.extend_from_slice(&V1.to_be_bytes());
    hdr.push(hdr_dcid.len() as u8);
    hdr.extend_from_slice(&hdr_dcid);
    let scid = rng.some(21);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(&scid);
    let token = if rng.chance(70) {
        Vec::new()
    } else {
        rng.some(80)
    };
    varint(rng, token.len() as u64, &mut hdr);
    hdr.extend_from_slice(&token);
    varint(rng, (pn_len + plaintext.len() + 16) as u64, &mut hdr);
    let pn_off = hdr.len();
    hdr.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);

    let mut body = plaintext.clone();
    let tag = keys
        .local
        .packet
        .encrypt_in_place(pn, &hdr, &mut body)
        .unwrap();
    body.extend_from_slice(tag.as_ref());
    let mut buf = hdr;
    buf.extend_from_slice(&body);
    let sample = buf[pn_off + 4..pn_off + 20].to_vec();
    {
        let (first, rest) = buf.split_at_mut(1);
        keys.local
            .header
            .encrypt_in_place(
                &sample,
                &mut first[0],
                &mut rest[pn_off - 1..pn_off - 1 + pn_len],
            )
            .unwrap();
    }
    let packet_len = buf.len();
    if rng.chance(30) {
        let extra = rng.some(64);
        buf.extend(extra); // coalesced data after the packet
    }
    Case {
        buf,
        packet_len,
        payload_off: pn_off + pn_len,
        plaintext,
        pn,
        pn_len,
        sender,
        key_dcid: (!from_packet).then_some(key_dcid),
    }
}

/// Change the input; returns the length passed to nbtls.
fn mutate(rng: &mut Rng, buf: &mut Vec<u8>) -> usize {
    match rng.below(10) {
        0..=2 => buf.len(), // genuine
        3..=5 => {
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(buf.len());
                match rng.below(3) {
                    0 => buf[i] ^= 1 << rng.below(8),
                    1 => buf[i] = rng.next() as u8,
                    _ => buf[i] = [0x00, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff][rng.below(8)],
                }
            }
            buf.len()
        }
        6 => {
            // the header fields that steer parsing: first byte, version, lengths
            let i = rng.below(buf.len().min(48));
            buf[i] = rng.next() as u8;
            buf.len()
        }
        7 => rng.below(buf.len() + 1), // cut
        8 => {
            let n = rng.below(1500);
            *buf = rng.bytes(n);
            if n > 0 && rng.chance(70) {
                buf[0] = 0xc0 | (buf[0] & 0x0f);
            }
            if n > 4 && rng.chance(70) {
                buf[1..5].copy_from_slice(&V1.to_be_bytes());
            }
            buf.len()
        }
        _ => {
            buf.truncate(rng.below(buf.len() + 1).max(1));
            buf.len()
        }
    }
}

const GUARD: usize = 32;

#[test]
fn qk6_initial_open_fuzz() {
    let seed = std::env::var("NBTLS_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x6e62_746c_735f_7175u64);
    let iters: usize = std::env::var("NBTLS_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    let mut rng = Rng(seed | 1);
    let mut counts = [0usize; 3]; // OK, AUTH_FAILED, MISUSE
    for it in 0..iters {
        let case = genuine(&mut rng);
        let mut input = case.buf.clone();
        let len = mutate(&mut rng, &mut input);
        let intact = len >= case.packet_len
            && input.len() >= case.packet_len
            && input[..case.packet_len] == case.buf[..case.packet_len];

        // guards around the region nbtls may touch; bytes past `len` are guarded too
        let mut mem = vec![0xA5u8; GUARD];
        mem.extend_from_slice(&input);
        mem.extend(std::iter::repeat_n(0x5A, GUARD));
        let before = mem.clone();
        let (dp, dl) = match &case.key_dcid {
            Some(d) => (d.as_ptr(), d.len()),
            None => (std::ptr::null(), 0),
        };
        let mut info = InitialInfo {
            packet_len: 0xdead,
            ..Default::default()
        };
        let r = unsafe {
            nbtls_quic_initial_open(
                V1,
                dp,
                dl,
                case.sender,
                mem.as_mut_ptr().add(GUARD),
                len,
                &mut info,
            )
        };
        let ctx = || {
            format!(
                "iteration {it} (seed {seed:#x}): len {len}, packet_len {}, result {r}",
                case.packet_len
            )
        };

        assert!(
            mem[..GUARD] == before[..GUARD] && mem[GUARD + len..] == before[GUARD + len..],
            "wrote outside pkt[0..len): {}",
            ctx()
        );
        match r {
            OK => {
                counts[0] += 1;
                assert!(intact, "OK for a changed packet: {}", ctx());
                assert_eq!(
                    info,
                    InitialInfo {
                        packet_len: case.packet_len,
                        payload_off: case.payload_off,
                        payload_len: case.plaintext.len(),
                        pn: case.pn,
                        pn_len: case.pn_len
                    },
                    "{}",
                    ctx()
                );
                assert_eq!(
                    &mem[GUARD + info.payload_off..GUARD + info.payload_off + info.payload_len],
                    &case.plaintext[..],
                    "{}",
                    ctx()
                );
            }
            AUTH_FAILED => {
                counts[1] += 1;
                assert!(!intact, "genuine packet not authentic: {}", ctx());
                assert_eq!(
                    info.packet_len,
                    0xdead,
                    "info written on failure: {}",
                    ctx()
                );
            }
            MISUSE => {
                counts[2] += 1;
                assert!(!intact, "genuine packet refused as malformed: {}", ctx());
                assert!(mem == before, "MISUSE changed pkt: {}", ctx());
                assert_eq!(
                    info.packet_len,
                    0xdead,
                    "info written on failure: {}",
                    ctx()
                );
            }
            _ => panic!("unexpected result: {}", ctx()),
        }
    }
    eprintln!(
        "initial_open fuzz: {iters} cases, OK {} / AUTH_FAILED {} / MISUSE {}",
        counts[0], counts[1], counts[2]
    );
    assert!(
        counts.iter().all(|&c| c > iters / 50),
        "every outcome exercised: {counts:?}"
    );
}

/// Same parser discipline for Retry verification: random input, any DCID
/// length, never OK, never a write, bounds respected (ReleaseSafe).
#[test]
fn qk6_retry_verify_fuzz() {
    let mut rng = Rng(0x72_6574_7279_u64);
    for _ in 0..20_000 {
        let pkt = rng.some(200);
        let odcid = rng.some(24);
        let r = unsafe {
            nbtls_quic_retry_verify(V1, odcid.as_ptr(), odcid.len(), pkt.as_ptr(), pkt.len())
        };
        if odcid.len() > 20 || pkt.len() < 16 {
            assert_eq!(r, MISUSE);
        } else {
            assert_eq!(r, AUTH_FAILED);
        }
    }
}
