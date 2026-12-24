// SPDX-License-Identifier: MIT
//! QUIC TLS and packet protection (nbtls `-Dquic`, CONTRACT-quic.md), behind
//! the cargo feature `quic`. A typed 1:1 wrapper of `nbtls_quic.h`; no QUIC
//! logic of its own.
//!
//! Guarantees added on top of the C ABI:
//! - [`Session`] owns the caller's `Ssl` (read-only view via [`Session::ssl`])
//!   and frees the qsession first (QM5).
//! - `Session` is `Send` but not `Sync` (the C side refuses overlapping calls).
//! - Keys are [`KeyId`]s, as in C: a stale, retired or foreign id is reported as
//!   [`Error::Misuse`], never undefined behaviour (QK3). Secrets never leave nbtls.
//!
//! `unsafe` is confined to the FFI calls below.

use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::ops::Range;

use foreign_types::ForeignType;
use openssl::ssl::{Ssl, SslRef};

use crate::Role;

mod sys {
    use libc::{c_char, c_int, c_void, size_t};
    #[repr(C)]
    pub struct nbtls_quic {
        _opaque: [u8; 0],
    }
    #[repr(C)]
    #[derive(Default)]
    pub struct nbtls_quic_key_info {
        pub suite: u16,
        pub level: u32,
        pub direction: u32,
        pub generation: u32,
        pub tag_len: u32,
        pub confidentiality_limit: u64,
        pub integrity_limit: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    pub struct nbtls_quic_initial_info {
        pub packet_len: size_t,
        pub payload_off: size_t,
        pub payload_len: size_t,
        pub pn: u64,
        pub pn_len: size_t,
    }
    pub const OK: c_int = 0;
    pub const WANT_DATA: c_int = 1;
    pub const ERROR: c_int = 2;
    pub const MISUSE: c_int = 3;
    pub const AUTH_FAILED: c_int = 4;
    pub const BUFFER_EXCEEDED: c_int = 5;
    pub const SHORT_BUFFER: c_int = 6;
    pub const ABI_VERSION: u32 = 1;
    pub const FEATURE_QUIC: u32 = 1;
    extern "C" {
        pub fn nbtls_features() -> u32;
        pub fn nbtls_quic_abi_version() -> u32;
        pub fn nbtls_quic_new(ssl: *mut c_void, role: c_int, flags: u32) -> *mut nbtls_quic;
        pub fn nbtls_quic_free(q: *mut nbtls_quic);
        pub fn nbtls_quic_set_transport_params(
            q: *mut nbtls_quic,
            p: *const u8,
            len: size_t,
        ) -> c_int;
        pub fn nbtls_quic_set_initial(
            q: *mut nbtls_quic,
            version: u32,
            dcid: *const u8,
            len: size_t,
            tx: *mut u64,
            rx: *mut u64,
        ) -> c_int;
        pub fn nbtls_quic_provide(
            q: *mut nbtls_quic,
            level: u32,
            buf: *const u8,
            len: size_t,
        ) -> c_int;
        pub fn nbtls_quic_handshake(q: *mut nbtls_quic) -> c_int;
        pub fn nbtls_quic_take_key(q: *mut nbtls_quic, id: *mut u64) -> c_int;
        pub fn nbtls_quic_take_crypto(
            q: *mut nbtls_quic,
            level: *mut u32,
            buf: *mut u8,
            len: size_t,
            out_n: *mut size_t,
        ) -> c_int;
        pub fn nbtls_quic_peer_transport_params(
            q: *mut nbtls_quic,
            buf: *mut u8,
            len: size_t,
            out_n: *mut size_t,
        ) -> c_int;
        pub fn nbtls_quic_alert(q: *const nbtls_quic) -> c_int;
        pub fn nbtls_quic_group(q: *const nbtls_quic) -> u16;
        pub fn nbtls_quic_last_error(q: *const nbtls_quic, buf: *mut c_char, len: size_t)
            -> size_t;
        pub fn nbtls_quic_seal(
            q: *mut nbtls_quic,
            id: u64,
            pn: u64,
            hdr: *const u8,
            hdr_len: size_t,
            payload: *mut u8,
            len: size_t,
            tag: *mut u8,
        ) -> c_int;
        pub fn nbtls_quic_open(
            q: *mut nbtls_quic,
            id: u64,
            pn: u64,
            hdr: *const u8,
            hdr_len: size_t,
            buf: *mut u8,
            len: size_t,
            out_len: *mut size_t,
        ) -> c_int;
        pub fn nbtls_quic_hp_mask(
            q: *mut nbtls_quic,
            id: u64,
            sample16: *const u8,
            mask5: *mut u8,
        ) -> c_int;
        pub fn nbtls_quic_get_key_info(
            q: *mut nbtls_quic,
            id: u64,
            info: *mut nbtls_quic_key_info,
        ) -> c_int;
        pub fn nbtls_quic_retire(q: *mut nbtls_quic, id: u64) -> c_int;
        pub fn nbtls_quic_key_update(q: *mut nbtls_quic, id: u64, next: *mut u64) -> c_int;
        pub fn nbtls_quic_initial_open(
            version: u32,
            dcid: *const u8,
            dcid_len: size_t,
            sender: c_int,
            pkt: *mut u8,
            len: size_t,
            out: *mut nbtls_quic_initial_info,
        ) -> c_int;
        pub fn nbtls_quic_initial_seal(
            version: u32,
            dcid: *const u8,
            dcid_len: size_t,
            sender: c_int,
            pn: u64,
            hdr: *const u8,
            hdr_len: size_t,
            payload: *mut u8,
            len: size_t,
            tag16: *mut u8,
        ) -> c_int;
        pub fn nbtls_quic_initial_open_payload(
            version: u32,
            dcid: *const u8,
            dcid_len: size_t,
            sender: c_int,
            pn: u64,
            hdr: *const u8,
            hdr_len: size_t,
            buf: *mut u8,
            len: size_t,
            out_len: *mut size_t,
        ) -> c_int;
        pub fn nbtls_quic_initial_hp_mask(
            version: u32,
            dcid: *const u8,
            dcid_len: size_t,
            sender: c_int,
            sample16: *const u8,
            mask5: *mut u8,
        ) -> c_int;
        pub fn nbtls_quic_retry_tag(
            version: u32,
            odcid: *const u8,
            odcid_len: size_t,
            pkt: *const u8,
            len: size_t,
            tag16: *mut u8,
        ) -> c_int;
        pub fn nbtls_quic_retry_verify(
            version: u32,
            odcid: *const u8,
            odcid_len: size_t,
            pkt: *const u8,
            len: size_t,
        ) -> c_int;
    }
}

/// AEAD tag length of every supported suite.
pub const TAG_LEN: usize = 16;
/// Header-protection sample length (RFC 9001 §5.4.2).
pub const SAMPLE_LEN: usize = 16;
/// Most CRYPTO bytes nbtls holds unconsumed (QM3).
pub const MAX_PENDING_IN: usize = 64 * 1024;
/// Most CRYPTO bytes nbtls holds unsent (QM3).
pub const MAX_PENDING_OUT: usize = 256 * 1024;

/// QUIC version (QK6).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V1,
}

impl Version {
    fn raw(self) -> u32 {
        match self {
            Version::V1 => 1,
        }
    }
}

/// Encryption level. There is no 0-RTT (QS6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    Initial,
    Handshake,
    Application,
}

impl Level {
    fn raw(self) -> u32 {
        match self {
            Level::Initial => 0,
            Level::Handshake => 2,
            Level::Application => 3,
        }
    }
    fn from_raw(v: u32) -> Result<Level, Error> {
        match v {
            0 => Ok(Level::Initial),
            2 => Ok(Level::Handshake),
            3 => Ok(Level::Application),
            other => Err(Error::Unknown(format!("level {other}"))),
        }
    }
}

/// Packet protection suite (QX1).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Read,
    Write,
}

/// One key inside a [`Session`] (QK1). Copyable; using one that is no longer
/// live, or one of another session, gives [`Error::Misuse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(NonZeroU64);

impl KeyId {
    fn raw(self) -> u64 {
        self.0.get()
    }
    fn from_raw(v: u64) -> Option<KeyId> {
        NonZeroU64::new(v).map(KeyId)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub suite: Suite,
    pub level: Level,
    pub direction: Direction,
    /// Key phase generation, 0 for the first key of a level (QK5).
    pub generation: u32,
    pub tag_len: usize,
    /// Packets this key may protect (RFC 9001 §6.6).
    pub confidentiality_limit: u64,
    /// Failed decryptions this key may see (RFC 9001 §6.6).
    pub integrity_limit: u64,
}

/// Where the payload of an opened Initial packet is (QK6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialInfo {
    /// Bytes of this packet; coalesced packets may follow.
    pub packet_len: usize,
    /// The decrypted payload, in place.
    pub payload: Range<usize>,
    /// Truncated packet number as sent.
    pub pn: u64,
    pub pn_len: usize,
}

/// Result of [`Session::handshake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Handshake complete and all provided bytes consumed.
    Done,
    /// More CRYPTO bytes are needed (QS1).
    WantData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `nbtls_quic_new` refused, or the library lacks the QUIC part.
    New(&'static str),
    /// Contract violation detected by nbtls; nothing was done.
    Misuse,
    /// The packet is not authentic; the key is unchanged (QK2).
    AuthFailed,
    /// More unconsumed CRYPTO bytes than [`MAX_PENDING_IN`]; nothing taken (QM3).
    BufferExceeded,
    /// Fatal handshake failure (QS5). `alert`: the TLS alert OpenSSL raised, if any;
    /// see [`Error::quic_error_code`].
    Fatal { alert: Option<u8>, detail: String },
    /// A status or value this binding does not know.
    Unknown(String),
}

impl Error {
    /// QUIC CONNECTION_CLOSE error code for a TLS alert: 0x0100 + alert (RFC 9001 §4.8).
    pub fn quic_error_code(&self) -> Option<u64> {
        match self {
            Error::Fatal { alert: Some(a), .. } => Some(0x100 + u64::from(*a)),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::New(why) => write!(f, "nbtls_quic_new: {why}"),
            Error::Misuse => write!(f, "nbtls QUIC contract violation (misuse)"),
            Error::AuthFailed => write!(f, "QUIC packet not authentic"),
            Error::BufferExceeded => write!(f, "too many unconsumed CRYPTO bytes"),
            Error::Fatal {
                alert: Some(a),
                detail,
            } => write!(f, "QUIC TLS error (alert {a}): {detail}"),
            Error::Fatal {
                alert: None,
                detail,
            } => write!(f, "QUIC TLS error: {detail}"),
            Error::Unknown(what) => write!(f, "nbtls QUIC: unknown {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Status of the standalone functions and the packet calls.
fn plain(st: libc::c_int) -> Result<(), Error> {
    match st {
        sys::OK => Ok(()),
        sys::MISUSE => Err(Error::Misuse),
        sys::AUTH_FAILED => Err(Error::AuthFailed),
        sys::BUFFER_EXCEEDED => Err(Error::BufferExceeded),
        sys::ERROR => Err(Error::Fatal {
            alert: None,
            detail: "internal failure".into(),
        }),
        other => Err(Error::Unknown(format!("status {other}"))),
    }
}

/// Whether the linked libnbtls has the QUIC part (B2).
pub fn available() -> bool {
    // SAFETY: plain queries.
    unsafe {
        sys::nbtls_features() & sys::FEATURE_QUIC != 0
            && sys::nbtls_quic_abi_version() == sys::ABI_VERSION
    }
}

/// One QUIC handshake and its keys (a qsession).
pub struct Session {
    raw: *mut sys::nbtls_quic,
    // dropped after Drop::drop ran nbtls_quic_free
    ssl: Ssl,
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

// SAFETY: the qsession may move between threads between calls; all methods
// take &mut self or &self and the type is !Sync, so calls never overlap.
unsafe impl Send for Session {}

impl Session {
    /// `ssl`: a TLS `Ssl` without a BIO and not started, configured by the
    /// caller (certificate, verification, ALPN, SNI, groups). nbtls takes its
    /// own reference, sets the role, filters the suites to those it can
    /// protect packets with (order kept, QX1) and installs OpenSSL's QUIC
    /// callbacks. On `Err` after OpenSSL was involved the `Ssl` is dropped
    /// (it may be partially configured, QM1).
    pub fn new(ssl: Ssl, role: Role) -> Result<Session, Error> {
        if !available() {
            return Err(Error::New(
                "libnbtls was built without -Dquic, or the QUIC ABI version differs",
            ));
        }
        let role = match role {
            Role::Server => 0,
            Role::Client => 1,
        };
        // SAFETY: ssl is a live SSL*; nbtls takes its own reference and never consumes ours.
        let raw = unsafe { sys::nbtls_quic_new(ssl.as_ptr().cast(), role, 0) };
        if raw.is_null() {
            return Err(Error::New("refused (SSL has a BIO, already started, no QUIC-capable suite, or allocation failure)"));
        }
        Ok(Session {
            raw,
            ssl,
            _not_sync: PhantomData,
        })
    }

    /// Read-only view of the caller's SSL (ALPN, peer certificate, …).
    pub fn ssl(&self) -> &SslRef {
        &self.ssl
    }

    /// Status of a stateful call; ERROR carries the alert and the reason.
    fn st(&self, st: libc::c_int) -> Result<(), Error> {
        match st {
            sys::ERROR => Err(Error::Fatal {
                alert: self.alert(),
                detail: self.last_error(),
            }),
            other => plain(other),
        }
    }

    /// Our transport parameters, before the first [`handshake`](Self::handshake) (QO3).
    pub fn set_transport_params(&mut self, params: &[u8]) -> Result<(), Error> {
        // SAFETY: params valid for its length; nbtls copies it.
        self.st(unsafe {
            sys::nbtls_quic_set_transport_params(self.raw, params.as_ptr(), params.len())
        })
    }

    /// Initial keys for `dcid` (RFC 9001 §5.2), as (write, read). Again after a
    /// Retry: the previous Initial keys are retired (QK6).
    pub fn set_initial(&mut self, version: Version, dcid: &[u8]) -> Result<(KeyId, KeyId), Error> {
        let (mut tx, mut rx) = (0u64, 0u64);
        // SAFETY: dcid valid for its length; out pointers valid.
        self.st(unsafe {
            sys::nbtls_quic_set_initial(
                self.raw,
                version.raw(),
                dcid.as_ptr(),
                dcid.len(),
                &mut tx,
                &mut rx,
            )
        })?;
        match (KeyId::from_raw(tx), KeyId::from_raw(rx)) {
            (Some(t), Some(r)) => Ok((t, r)),
            _ => Err(Error::Unknown("key id 0".into())),
        }
    }

    /// Received CRYPTO bytes, in order, at the current read level (QO5, QS3).
    pub fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), Error> {
        // SAFETY: data valid for its length; nbtls copies it.
        self.st(unsafe {
            sys::nbtls_quic_provide(self.raw, level.raw(), data.as_ptr(), data.len())
        })
    }

    /// Drive the handshake and post-handshake messages (QS1, QS4). Then take
    /// all keys ([`take_key`](Self::take_key)) before CRYPTO bytes (QS2).
    pub fn handshake(&mut self) -> Result<Progress, Error> {
        // SAFETY: raw is live until Drop.
        match unsafe { sys::nbtls_quic_handshake(self.raw) } {
            sys::OK => Ok(Progress::Done),
            sys::WANT_DATA => Ok(Progress::WantData),
            other => self.st(other).map(|_| Progress::Done),
        }
    }

    /// Next new key, or `None` (QS2).
    pub fn take_key(&mut self) -> Result<Option<KeyId>, Error> {
        let mut id = 0u64;
        // SAFETY: out pointer valid.
        self.st(unsafe { sys::nbtls_quic_take_key(self.raw, &mut id) })?;
        Ok(KeyId::from_raw(id))
    }

    /// CRYPTO bytes to send, one level per call, into `buf`: `Some((level, n))`,
    /// or `None` when there are none. `Misuse` while new keys are waiting (QS2).
    pub fn take_crypto(&mut self, buf: &mut [u8]) -> Result<Option<(Level, usize)>, Error> {
        let (mut level, mut n) = (0u32, 0usize);
        // SAFETY: buf valid for its length; nbtls writes at most that much.
        self.st(unsafe {
            sys::nbtls_quic_take_crypto(self.raw, &mut level, buf.as_mut_ptr(), buf.len(), &mut n)
        })?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some((Level::from_raw(level)?, n.min(buf.len()))))
    }

    /// The peer's transport parameters, or `None` before they arrived (QS7).
    pub fn peer_transport_params(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut buf = vec![0u8; 512];
        loop {
            let mut n = 0usize;
            // SAFETY: buf valid for its length; on SHORT_BUFFER nothing is copied and n = size needed.
            match unsafe {
                sys::nbtls_quic_peer_transport_params(self.raw, buf.as_mut_ptr(), buf.len(), &mut n)
            } {
                sys::OK => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                sys::WANT_DATA => return Ok(None),
                sys::SHORT_BUFFER if n > buf.len() => buf.resize(n, 0),
                other => return self.st(other).map(|_| None),
            }
        }
    }

    /// TLS alert of the failure, if OpenSSL raised one (QS5).
    pub fn alert(&self) -> Option<u8> {
        // SAFETY: raw is live until Drop.
        let a = unsafe { sys::nbtls_quic_alert(self.raw) };
        u8::try_from(a).ok()
    }

    /// Negotiated key exchange group, IANA codepoint; None before one is
    /// chosen (CONTRACT-quic QG1). Names: [`crate::group_name`].
    pub fn group(&self) -> Option<u16> {
        // SAFETY: raw is live until Drop.
        std::num::NonZeroU16::new(unsafe { sys::nbtls_quic_group(self.raw) }).map(|g| g.get())
    }

    pub fn last_error(&self) -> String {
        let mut b = [0u8; 256];
        // SAFETY: nbtls writes at most len bytes, NUL-terminated, and returns the count before the NUL (QE2).
        let n = unsafe { sys::nbtls_quic_last_error(self.raw, b.as_mut_ptr().cast(), b.len()) };
        String::from_utf8_lossy(&b[..n.min(b.len() - 1)]).into_owned()
    }

    /// Encrypt `payload` in place for packet number `pn` with `header` as AAD;
    /// returns the tag (QK2).
    pub fn seal(
        &mut self,
        key: KeyId,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Error> {
        let mut tag = [0u8; TAG_LEN];
        // SAFETY: header / payload valid for their lengths; tag is 16 bytes.
        plain(unsafe {
            sys::nbtls_quic_seal(
                self.raw,
                key.raw(),
                pn,
                header.as_ptr(),
                header.len(),
                payload.as_mut_ptr(),
                payload.len(),
                tag.as_mut_ptr(),
            )
        })?;
        Ok(tag)
    }

    /// Decrypt `buf` (= ciphertext ‖ tag) in place; returns the plaintext
    /// length (`buf[..n]`). [`Error::AuthFailed`]: not authentic, key unchanged (QK2).
    pub fn open(
        &mut self,
        key: KeyId,
        pn: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        let mut n = 0usize;
        // SAFETY: header / buf valid for their lengths; nbtls writes only inside buf.
        plain(unsafe {
            sys::nbtls_quic_open(
                self.raw,
                key.raw(),
                pn,
                header.as_ptr(),
                header.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut n,
            )
        })?;
        Ok(n.min(buf.len()))
    }

    /// Header-protection mask for a 16-byte sample (RFC 9001 §5.4).
    pub fn hp_mask(&mut self, key: KeyId, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], Error> {
        let mut mask = [0u8; 5];
        // SAFETY: sample is 16 bytes, mask 5.
        plain(unsafe {
            sys::nbtls_quic_hp_mask(self.raw, key.raw(), sample.as_ptr(), mask.as_mut_ptr())
        })?;
        Ok(mask)
    }

    pub fn key_info(&mut self, key: KeyId) -> Result<KeyInfo, Error> {
        let mut i = sys::nbtls_quic_key_info::default();
        // SAFETY: out pointer valid.
        plain(unsafe { sys::nbtls_quic_get_key_info(self.raw, key.raw(), &mut i) })?;
        Ok(KeyInfo {
            suite: match i.suite {
                0x1301 => Suite::Aes128GcmSha256,
                0x1302 => Suite::Aes256GcmSha384,
                0x1303 => Suite::ChaCha20Poly1305Sha256,
                other => return Err(Error::Unknown(format!("suite {other:#06x}"))),
            },
            level: Level::from_raw(i.level)?,
            direction: match i.direction {
                0 => Direction::Read,
                1 => Direction::Write,
                other => return Err(Error::Unknown(format!("direction {other}"))),
            },
            generation: i.generation,
            tag_len: i.tag_len as usize,
            confidentiality_limit: i.confidentiality_limit,
            integrity_limit: i.integrity_limit,
        })
    }

    /// Wipe the key; its id is dead afterwards (QK4).
    pub fn retire(&mut self, key: KeyId) -> Result<(), Error> {
        // SAFETY: raw is live until Drop.
        plain(unsafe { sys::nbtls_quic_retire(self.raw, key.raw()) })
    }

    /// Next key phase of the same direction (APPLICATION keys only); `key`
    /// stays live (QK5).
    pub fn key_update(&mut self, key: KeyId) -> Result<KeyId, Error> {
        let mut next = 0u64;
        // SAFETY: out pointer valid.
        plain(unsafe { sys::nbtls_quic_key_update(self.raw, key.raw(), &mut next) })?;
        KeyId::from_raw(next).ok_or_else(|| Error::Unknown("key id 0".into()))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: raw came from nbtls_quic_new and is freed exactly once; the Ssl
        // is dropped after this (field order), and stays safe either way (QM5).
        unsafe { sys::nbtls_quic_free(self.raw) };
    }
}

/// Remove header protection from the first packet in `pkt` (an Initial) and
/// decrypt its payload in place. `dcid`: `None` takes it from the packet (a
/// client's first Initial). `pkt` may be untrusted: nbtls touches only `pkt`,
/// and on `Misuse` (malformed) leaves it unchanged; on `AuthFailed` the
/// packet's bytes are unspecified (QK6).
pub fn initial_open(
    version: Version,
    dcid: Option<&[u8]>,
    sender: Role,
    pkt: &mut [u8],
) -> Result<InitialInfo, Error> {
    let (dp, dl) = match dcid {
        Some(d) => (d.as_ptr(), d.len()),
        None => (std::ptr::null(), 0),
    };
    let sender = match sender {
        Role::Server => 0,
        Role::Client => 1,
    };
    let mut i = sys::nbtls_quic_initial_info::default();
    // SAFETY: dcid / pkt valid for their lengths; nbtls reads and writes only inside pkt; allocates nothing.
    plain(unsafe {
        sys::nbtls_quic_initial_open(
            version.raw(),
            dp,
            dl,
            sender,
            pkt.as_mut_ptr(),
            pkt.len(),
            &mut i,
        )
    })?;
    let end = i
        .payload_off
        .checked_add(i.payload_len)
        .filter(|&e| e <= pkt.len() && i.packet_len <= pkt.len());
    let Some(end) = end else {
        return Err(Error::Unknown("initial info out of bounds".into()));
    };
    Ok(InitialInfo {
        packet_len: i.packet_len,
        payload: i.payload_off..end,
        pn: i.pn,
        pn_len: i.pn_len,
    })
}

fn role_raw(r: Role) -> libc::c_int {
    match r {
        Role::Server => 0,
        Role::Client => 1,
    }
}

/// Seal an Initial packet's payload without a [`Session`] (QK7): keys from
/// (`version`, `dcid` = the client's original DCID, `sender`), derived per call.
pub fn initial_seal(
    version: Version,
    dcid: &[u8],
    sender: Role,
    pn: u64,
    header: &[u8],
    payload: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    let mut tag = [0u8; TAG_LEN];
    // SAFETY: inputs valid for their lengths; tag is 16 bytes; nothing is kept.
    plain(unsafe {
        sys::nbtls_quic_initial_seal(
            version.raw(),
            dcid.as_ptr(),
            dcid.len(),
            role_raw(sender),
            pn,
            header.as_ptr(),
            header.len(),
            payload.as_mut_ptr(),
            payload.len(),
            tag.as_mut_ptr(),
        )
    })?;
    Ok(tag)
}

/// Open an Initial packet's payload (`buf` = ciphertext ‖ tag) without a
/// [`Session`] (QK7); returns the plaintext length.
pub fn initial_open_payload(
    version: Version,
    dcid: &[u8],
    sender: Role,
    pn: u64,
    header: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    let mut n = 0usize;
    // SAFETY: inputs valid for their lengths; nbtls writes only inside buf.
    plain(unsafe {
        sys::nbtls_quic_initial_open_payload(
            version.raw(),
            dcid.as_ptr(),
            dcid.len(),
            role_raw(sender),
            pn,
            header.as_ptr(),
            header.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut n,
        )
    })?;
    Ok(n.min(buf.len()))
}

/// Header-protection mask of the Initial keys without a [`Session`] (QK7).
pub fn initial_hp_mask(
    version: Version,
    dcid: &[u8],
    sender: Role,
    sample: &[u8; SAMPLE_LEN],
) -> Result<[u8; 5], Error> {
    let mut mask = [0u8; 5];
    // SAFETY: sample 16 bytes, mask 5.
    plain(unsafe {
        sys::nbtls_quic_initial_hp_mask(
            version.raw(),
            dcid.as_ptr(),
            dcid.len(),
            role_raw(sender),
            sample.as_ptr(),
            mask.as_mut_ptr(),
        )
    })?;
    Ok(mask)
}

/// Retry integrity tag (RFC 9001 §5.8); `pkt` is the Retry packet without the tag.
pub fn retry_tag(version: Version, odcid: &[u8], pkt: &[u8]) -> Result<[u8; TAG_LEN], Error> {
    let mut tag = [0u8; TAG_LEN];
    // SAFETY: inputs valid for their lengths; tag is 16 bytes.
    plain(unsafe {
        sys::nbtls_quic_retry_tag(
            version.raw(),
            odcid.as_ptr(),
            odcid.len(),
            pkt.as_ptr(),
            pkt.len(),
            tag.as_mut_ptr(),
        )
    })?;
    Ok(tag)
}

/// Check a Retry packet's tag (`pkt` includes it): `Ok(true)` authentic, `Ok(false)` not.
pub fn retry_verify(version: Version, odcid: &[u8], pkt: &[u8]) -> Result<bool, Error> {
    // SAFETY: inputs valid for their lengths.
    match plain(unsafe {
        sys::nbtls_quic_retry_verify(
            version.raw(),
            odcid.as_ptr(),
            odcid.len(),
            pkt.as_ptr(),
            pkt.len(),
        )
    }) {
        Ok(()) => Ok(true),
        Err(Error::AuthFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod type_guarantees {
    use super::*;
    static_assertions::assert_impl_all!(Session: Send);
    static_assertions::assert_not_impl_any!(Session: Sync);
}
