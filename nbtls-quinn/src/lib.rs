// SPDX-License-Identifier: MIT
//! quinn crypto provider on nbtls: OpenSSL (≥ 3.5, third-party QUIC TLS API)
//! does the TLS 1.3 handshake, nbtls the key schedule and packet protection.
//! This crate is glue only — it implements quinn-proto's `crypto` traits on top
//! of `nbtls::quic` and holds no secret: keys stay inside the nbtls qsession
//! and are named by id; Initial keys come from nbtls's standalone Initial
//! functions (derived from the DCID, which is on the wire).
//!
//! ```ignore
//! let server = nbtls_quinn::server_config(server_ctx)?;     // openssl SslContext, configured as usual
//! let ep = quinn::Endpoint::new(nbtls_quinn::endpoint_config(), Some(server), socket, runtime)?;
//! ```
//!
//! Versions: QUIC v1 only. No 0-RTT. Stateless-reset HMAC and address
//! validation tokens use OpenSSL too (HMAC-SHA256, AES-256-GCM), so quinn
//! needs neither ring nor aws-lc.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::BytesMut;
use nbtls::quic::{self, Direction, KeyId, KeyInfo, Level, Progress, Version};
use nbtls::Role;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::ssl::{NameType, Ssl, SslContext};
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};

const V1: u32 = 0x0000_0001;
/// RFC 9001 §6.6, AES-128-GCM (the Initial suite)
const INITIAL_LIMITS: (u64, u64) = (1 << 23, 1 << 52);

fn version(v: u32) -> Option<Version> {
    (v == V1).then_some(Version::V1)
}

fn role(side: Side) -> Role {
    match side {
        Side::Client => Role::Client,
        Side::Server => Role::Server,
    }
}

fn peer(side: Side) -> Side {
    match side {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    }
}

type Shared = Arc<Mutex<quic::Session>>;

fn lock(s: &Shared) -> MutexGuard<'_, quic::Session> {
    // a panic while holding the lock leaves the qsession consistent (each nbtls call is atomic)
    s.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- header protection

/// RFC 9001 §5.4.1, as quinn's rustls provider does it: the packet number
/// length is read from the unprotected first byte.
fn apply_mask(mask: &[u8; 5], packet: &mut [u8], pn_offset: usize, protect: bool) {
    let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    let pn_len = |first: u8| (first & 0x03) as usize + 1;
    let n = if protect {
        let n = pn_len(packet[0]);
        packet[0] ^= mask[0] & bits;
        n
    } else {
        packet[0] ^= mask[0] & bits;
        pn_len(packet[0])
    };
    for (b, m) in packet[pn_offset..pn_offset + n].iter_mut().zip(&mask[1..]) {
        *b ^= m;
    }
}

fn sample(packet: &[u8], pn_offset: usize) -> [u8; quic::SAMPLE_LEN] {
    packet[pn_offset + 4..pn_offset + 4 + quic::SAMPLE_LEN]
        .try_into()
        .expect("packet shorter than the header-protection sample")
}

// ---------------------------------------------------------------- keys inside the qsession

/// One nbtls key id, retired (wiped in nbtls) when the last user drops it.
struct KeyHandle {
    s: Shared,
    id: KeyId,
    info: KeyInfo,
}

impl Drop for KeyHandle {
    fn drop(&mut self) {
        let _ = lock(&self.s).retire(self.id);
    }
}

struct NbPacketKey(Arc<KeyHandle>);

impl PacketKey for NbPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag) = rest.split_at_mut(rest.len() - quic::TAG_LEN);
        let t = lock(&self.0.s)
            .seal(self.0.id, packet, header, payload)
            .expect("nbtls seal refused (contract violation)");
        tag.copy_from_slice(&t);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let n = lock(&self.0.s)
            .open(self.0.id, packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        payload.truncate(n);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.info.tag_len
    }
    fn confidentiality_limit(&self) -> u64 {
        self.0.info.confidentiality_limit
    }
    fn integrity_limit(&self) -> u64 {
        self.0.info.integrity_limit
    }
}

struct NbHeaderKey(Arc<KeyHandle>);

impl NbHeaderKey {
    fn mask(&self, packet: &[u8], pn_offset: usize) -> [u8; 5] {
        lock(&self.0.s)
            .hp_mask(self.0.id, &sample(packet, pn_offset))
            .expect("nbtls hp_mask refused (contract violation)")
    }
}

impl HeaderKey for NbHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let m = self.mask(packet, pn_offset);
        apply_mask(&m, packet, pn_offset, false);
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let m = self.mask(packet, pn_offset);
        apply_mask(&m, packet, pn_offset, true);
    }
    fn sample_size(&self) -> usize {
        quic::SAMPLE_LEN
    }
}

// ---------------------------------------------------------------- Initial keys (no qsession)

/// Initial keys of `sender` for the client's original DCID (nbtls QK7).
#[derive(Clone)]
struct InitialKey {
    dcid: ConnectionId,
    sender: Role,
}

impl PacketKey for InitialKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag) = rest.split_at_mut(rest.len() - quic::TAG_LEN);
        let t = quic::initial_seal(
            Version::V1,
            &self.dcid,
            self.sender,
            packet,
            header,
            payload,
        )
        .expect("nbtls initial_seal refused");
        tag.copy_from_slice(&t);
    }
    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let n = quic::initial_open_payload(
            Version::V1,
            &self.dcid,
            self.sender,
            packet,
            header,
            payload.as_mut(),
        )
        .map_err(|_| CryptoError)?;
        payload.truncate(n);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        quic::TAG_LEN
    }
    fn confidentiality_limit(&self) -> u64 {
        INITIAL_LIMITS.0
    }
    fn integrity_limit(&self) -> u64 {
        INITIAL_LIMITS.1
    }
}

impl HeaderKey for InitialKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let m = quic::initial_hp_mask(
            Version::V1,
            &self.dcid,
            self.sender,
            &sample(packet, pn_offset),
        )
        .expect("nbtls initial_hp_mask refused");
        apply_mask(&m, packet, pn_offset, false);
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let m = quic::initial_hp_mask(
            Version::V1,
            &self.dcid,
            self.sender,
            &sample(packet, pn_offset),
        )
        .expect("nbtls initial_hp_mask refused");
        apply_mask(&m, packet, pn_offset, true);
    }
    fn sample_size(&self) -> usize {
        quic::SAMPLE_LEN
    }
}

fn initial_keys(dcid: &ConnectionId, side: Side) -> Keys {
    let local = InitialKey {
        dcid: *dcid,
        sender: role(side),
    };
    let remote = InitialKey {
        dcid: *dcid,
        sender: role(peer(side)),
    };
    Keys {
        header: KeyPair {
            local: Box::new(local.clone()),
            remote: Box::new(remote.clone()),
        },
        packet: KeyPair {
            local: Box::new(local),
            remote: Box::new(remote),
        },
    }
}

// ---------------------------------------------------------------- the session

/// What quinn's `handshake_data()` returns for an nbtls session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeData {
    /// The negotiated ALPN protocol, if any.
    pub protocol: Option<Vec<u8>>,
    /// The server name the client sent (servers only).
    pub server_name: Option<String>,
    /// The negotiated key exchange group, IANA codepoint (nbtls QG1); names:
    /// `nbtls::group_name`.
    pub group: Option<u16>,
}

/// quinn's `crypto::Session` over one nbtls qsession.
struct NbSession {
    s: Result<Shared, String>,
    side: Side,
    started: bool,
    done: bool,
    got_handshake_data: bool,
    /// level CRYPTO bytes from quinn are provided at (nbtls QS3)
    read_level: Level,
    /// level of the space quinn is writing CRYPTO bytes to
    write_level: Level,
    /// keys taken from nbtls, not yet handed to quinn
    keys: Vec<Arc<KeyHandle>>,
    /// CRYPTO bytes taken from nbtls, not yet handed to quinn
    out: VecDeque<(Level, Vec<u8>)>,
    /// current 1-RTT generation (read, write), for next_1rtt_keys
    app: Option<(Arc<KeyHandle>, Arc<KeyHandle>)>,
}

fn terr(code: TransportErrorCode, reason: String) -> TransportError {
    let mut t = TransportError::from(code);
    t.reason = reason;
    t
}

fn transport_error(e: quic::Error) -> TransportError {
    match e {
        quic::Error::Fatal {
            alert: Some(a),
            detail,
        } => terr(TransportErrorCode::crypto(a), format!("TLS: {detail}")),
        quic::Error::BufferExceeded => terr(
            TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            "nbtls: CRYPTO buffer".into(),
        ),
        other => terr(
            TransportErrorCode::PROTOCOL_VIOLATION,
            format!("nbtls: {other}"),
        ),
    }
}

impl NbSession {
    fn new(ssl: Result<Ssl, String>, side: Side, params: &TransportParameters) -> NbSession {
        let s = ssl.and_then(|ssl| {
            let mut q = quic::Session::new(ssl, role(side)).map_err(|e| e.to_string())?;
            let mut tp = Vec::new();
            params.write(&mut tp);
            q.set_transport_params(&tp).map_err(|e| e.to_string())?;
            Ok(Arc::new(Mutex::new(q)))
        });
        NbSession {
            s,
            side,
            started: false,
            done: false,
            got_handshake_data: false,
            read_level: Level::Initial,
            write_level: Level::Initial,
            keys: Vec::new(),
            out: VecDeque::new(),
            app: None,
        }
    }

    fn shared(&self) -> Result<&Shared, TransportError> {
        self.s.as_ref().map_err(|e| {
            terr(
                TransportErrorCode::INTERNAL_ERROR,
                format!("nbtls session setup failed: {e}"),
            )
        })
    }

    /// Drive nbtls once and pull keys (first, QS2) and CRYPTO bytes.
    fn drive(&mut self, input: Option<&[u8]>) -> Result<(), TransportError> {
        let s = self.shared()?.clone();
        let mut g = lock(&s);
        if let Some(buf) = input {
            g.provide(self.read_level, buf).map_err(transport_error)?;
        }
        self.done = g.handshake().map_err(transport_error)? == Progress::Done;
        self.started = true;
        while let Some(id) = g.take_key().map_err(transport_error)? {
            let info = g.key_info(id).map_err(transport_error)?;
            if info.direction == Direction::Read {
                self.read_level = info.level; // nbtls reads at its newest read key's level
            }
            self.keys.push(Arc::new(KeyHandle {
                s: s.clone(),
                id,
                info,
            }));
        }
        let mut buf = [0u8; 4096];
        while let Some((level, n)) = g.take_crypto(&mut buf).map_err(transport_error)? {
            match self.out.back_mut() {
                Some((l, v)) if *l == level => v.extend_from_slice(&buf[..n]),
                _ => self.out.push_back((level, buf[..n].to_vec())),
            }
        }
        if !self.got_handshake_data {
            let ssl = g.ssl();
            let server_name =
                self.side == Side::Server && ssl.servername(NameType::HOST_NAME).is_some();
            if ssl.selected_alpn_protocol().is_some() || server_name || self.done {
                self.got_handshake_data = true;
                return Ok(()); // reported by read_handshake
            }
        }
        Ok(())
    }

    fn take(&mut self, level: Level, dir: Direction) -> Option<Arc<KeyHandle>> {
        let i = self
            .keys
            .iter()
            .position(|k| k.info.level == level && k.info.direction == dir)?;
        Some(self.keys.remove(i))
    }

    fn has(&self, level: Level, dir: Direction) -> bool {
        self.keys
            .iter()
            .any(|k| k.info.level == level && k.info.direction == dir)
    }
}

impl crypto::Session for NbSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        let g = lock(self.s.as_ref().ok()?);
        let ssl = g.ssl();
        Some(Box::new(HandshakeData {
            group: g.group(),
            protocol: ssl.selected_alpn_protocol().map(<[u8]>::to_vec),
            server_name: match self.side {
                Side::Server => ssl.servername(NameType::HOST_NAME).map(str::to_string),
                Side::Client => None,
            },
        }))
    }

    /// The peer's certificate chain, DER, leaf first (`Vec<Vec<u8>>`).
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let g = lock(self.s.as_ref().ok()?);
        let ssl = g.ssl();
        let leaf = ssl.peer_certificate()?.to_der().ok()?;
        let mut chain = vec![leaf.clone()];
        if let Some(stack) = ssl.peer_cert_chain() {
            for c in stack {
                if let Ok(d) = c.to_der() {
                    if d != leaf {
                        chain.push(d);
                    }
                }
            }
        }
        Some(Box::new(chain))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None // no 0-RTT (nbtls QS6)
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.side {
            Side::Client => Some(false),
            Side::Server => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        !self.done
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let before = self.got_handshake_data;
        self.drive(Some(buf))?;
        Ok(!before && self.got_handshake_data)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let s = self.shared()?;
        let tp = lock(s).peer_transport_params().map_err(transport_error)?;
        match tp {
            None => Ok(None),
            Some(b) => Ok(Some(
                TransportParameters::read(self.side, &mut &b[..]).map_err(TransportError::from)?,
            )),
        }
    }

    /// Bytes for the current space; then, once both keys of the next level
    /// exist, those keys (quinn switches spaces after this call).
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if !self.started && self.side == Side::Client {
            // the ClientHello; a failure surfaces on the next read_handshake
            let _ = self.drive(None);
        }
        while matches!(self.out.front(), Some((l, _)) if *l == self.write_level) {
            buf.extend_from_slice(&self.out.pop_front().unwrap().1);
        }
        let next = match self.write_level {
            Level::Initial => Level::Handshake,
            Level::Handshake => Level::Application,
            Level::Application => return None,
        };
        // a server gets its 1-RTT read key only with the client's Finished:
        // quinn moves to 1-RTT once both exist
        if !(self.has(next, Direction::Read) && self.has(next, Direction::Write)) {
            return None;
        }
        let r = self.take(next, Direction::Read).unwrap();
        let w = self.take(next, Direction::Write).unwrap();
        if next == Level::Application {
            self.app = Some((r.clone(), w.clone()));
        }
        self.write_level = next;
        Some(Keys {
            header: KeyPair {
                local: Box::new(NbHeaderKey(w.clone())),
                remote: Box::new(NbHeaderKey(r.clone())),
            },
            packet: KeyPair {
                local: Box::new(NbPacketKey(w)),
                remote: Box::new(NbPacketKey(r)),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (r, w) = self.app.as_ref()?;
        let s = r.s.clone();
        let next = {
            let mut g = lock(&s);
            let nr = g.key_update(r.id).ok()?;
            let nw = g.key_update(w.id).ok()?;
            let (ir, iw) = (g.key_info(nr).ok()?, g.key_info(nw).ok()?);
            (
                Arc::new(KeyHandle {
                    s: s.clone(),
                    id: nr,
                    info: ir,
                }),
                Arc::new(KeyHandle {
                    s: s.clone(),
                    id: nw,
                    info: iw,
                }),
            )
        }; // lock released: replacing self.app may drop (retire) a handle
        self.app = Some((next.0.clone(), next.1.clone()));
        Some(KeyPair {
            local: Box::new(NbPacketKey(next.1)),
            remote: Box::new(NbPacketKey(next.0)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let mut pkt = Vec::with_capacity(header.len() + payload.len());
        pkt.extend_from_slice(header);
        pkt.extend_from_slice(payload);
        quic::retry_verify(Version::V1, orig_dst_cid, &pkt) == Ok(true)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let label = std::str::from_utf8(label).map_err(|_| ExportKeyingMaterialError)?;
        let s = self.s.as_ref().map_err(|_| ExportKeyingMaterialError)?;
        lock(s)
            .ssl()
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)
    }
}

// ---------------------------------------------------------------- configs

/// quinn `crypto::ClientConfig`: one `Ssl` per connection from `ctx`
/// (configure verification, ALPN, groups there). The server name becomes SNI
/// and, with `verify_hostname`, the name the certificate must match.
pub struct ClientConfig {
    ctx: SslContext,
    verify_hostname: bool,
}

impl ClientConfig {
    pub fn new(ctx: SslContext) -> ClientConfig {
        ClientConfig {
            ctx,
            verify_hostname: true,
        }
    }
    /// Turn off the hostname check (the context's verify mode still applies).
    pub fn without_hostname_verification(mut self) -> ClientConfig {
        self.verify_hostname = false;
        self
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        v: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        version(v).ok_or(ConnectError::UnsupportedVersion)?;
        let mut ssl = Ssl::new(&self.ctx)
            .map_err(|e| ConnectError::InvalidServerName(format!("TLS setup: {e}")))?;
        let is_ip = server_name.parse::<std::net::IpAddr>().is_ok();
        if !is_ip {
            ssl.set_hostname(server_name)
                .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        }
        if self.verify_hostname {
            let p = ssl.param_mut();
            let r = if is_ip {
                p.set_ip(server_name.parse().unwrap())
            } else {
                p.set_host(server_name)
            };
            r.map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        }
        let sess = NbSession::new(Ok(ssl), Side::Client, params);
        if let Err(e) = &sess.s {
            return Err(ConnectError::InvalidServerName(format!("TLS setup: {e}")));
        }
        Ok(Box::new(sess))
    }
}

/// quinn `crypto::ServerConfig`: one `Ssl` per connection from `ctx`
/// (certificate, ALPN selection, client verification).
pub struct ServerConfig {
    ctx: SslContext,
}

impl ServerConfig {
    pub fn new(ctx: SslContext) -> ServerConfig {
        ServerConfig { ctx }
    }
}

impl crypto::ServerConfig for ServerConfig {
    fn initial_keys(&self, v: u32, dst_cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        version(v).ok_or(UnsupportedVersion)?;
        Ok(initial_keys(dst_cid, Side::Server))
    }

    fn retry_tag(&self, v: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let v = version(v).expect("retry for an unsupported version");
        quic::retry_tag(v, orig_dst_cid, packet).expect("nbtls retry_tag refused")
    }

    fn start_session(
        self: Arc<Self>,
        _v: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // a failure here (allocation, no QUIC-capable suite in ctx) fails the
        // connection at its first CRYPTO frame (trait has no error path)
        let ssl = Ssl::new(&self.ctx).map_err(|e| e.to_string());
        Box::new(NbSession::new(ssl, Side::Server, params))
    }
}

// ---------------------------------------------------------------- reset and token keys (OpenSSL)

/// Stateless-reset key: HMAC-SHA256 (OpenSSL), 64 random bytes.
pub struct HmacKey([u8; 64]);

impl HmacKey {
    pub fn random() -> HmacKey {
        let mut k = [0u8; 64];
        openssl::rand::rand_bytes(&mut k).expect("OpenSSL RNG");
        HmacKey(k)
    }
    fn mac(&self, data: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.0, &[data])
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let k = PKey::hmac(key).expect("HMAC key");
    let mut s = Signer::new(MessageDigest::sha256(), &k).expect("HMAC-SHA256");
    for p in parts {
        s.update(p).expect("HMAC update");
    }
    let mut out = [0u8; 32];
    s.sign(&mut out).expect("HMAC sign");
    out
}

impl crypto::HmacKey for HmacKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        out.copy_from_slice(&self.mac(data));
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let m = self.mac(data);
        if signature.len() == m.len() && openssl::memcmp::eq(&m, signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

/// Address-validation token key, as quinn's rustls providers do it: a random PRK;
/// per token, AES-256-GCM key = HKDF-Expand-SHA256(PRK, random bytes)
/// (one block: HMAC(PRK, info ‖ 0x01)), zero nonce (the key is single-use).
pub struct TokenKey([u8; 32]);

impl TokenKey {
    pub fn random() -> TokenKey {
        let mut k = [0u8; 32];
        openssl::rand::rand_bytes(&mut k).expect("OpenSSL RNG");
        TokenKey(k)
    }
}

impl crypto::HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn crypto::AeadKey> {
        Box::new(TokenAead(hmac_sha256(&self.0, &[random_bytes, &[1]])))
    }
}

struct TokenAead([u8; 32]);

impl crypto::AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, aad: &[u8]) -> Result<(), CryptoError> {
        let mut tag = [0u8; 16];
        let ct = encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.0,
            Some(&[0u8; 12]),
            aad,
            data,
            &mut tag,
        )
        .map_err(|_| CryptoError)?;
        *data = ct;
        data.extend_from_slice(&tag);
        Ok(())
    }
    fn open<'a>(&self, data: &'a mut [u8], aad: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        let n = data.len().checked_sub(16).ok_or(CryptoError)?;
        let (ct, tag) = data.split_at(n);
        let pt = decrypt_aead(
            Cipher::aes_256_gcm(),
            &self.0,
            Some(&[0u8; 12]),
            aad,
            ct,
            tag,
        )
        .map_err(|_| CryptoError)?;
        data[..pt.len()].copy_from_slice(&pt);
        Ok(&mut data[..pt.len()])
    }
}

// ---------------------------------------------------------------- convenience

/// quinn `EndpointConfig` with an OpenSSL stateless-reset key.
pub fn endpoint_config() -> quinn_proto::EndpointConfig {
    quinn_proto::EndpointConfig::new(Arc::new(HmacKey::random()))
}

/// quinn `ServerConfig` on nbtls, with an OpenSSL token key. Fails if the
/// linked libnbtls has no QUIC part.
pub fn server_config(ctx: SslContext) -> Result<quinn_proto::ServerConfig, quic::Error> {
    check()?;
    Ok(quinn_proto::ServerConfig::new(
        Arc::new(ServerConfig::new(ctx)),
        Arc::new(TokenKey::random()),
    ))
}

/// quinn `ClientConfig` on nbtls.
pub fn client_config(ctx: SslContext) -> Result<quinn_proto::ClientConfig, quic::Error> {
    check()?;
    Ok(quinn_proto::ClientConfig::new(Arc::new(ClientConfig::new(
        ctx,
    ))))
}

fn check() -> Result<(), quic::Error> {
    if quic::available() {
        Ok(())
    } else {
        Err(quic::Error::New("libnbtls was built without -Dquic"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_roundtrip_long_and_short() {
        for first in [0xc0u8, 0xc3, 0x40, 0x43] {
            let mut p = vec![first, 1, 2, 3, 4, 5, 6, 7];
            p.extend_from_slice(&[9u8; 20]);
            let orig = p.clone();
            let m = [0xff, 0x11, 0x22, 0x33, 0x44];
            apply_mask(&m, &mut p, 1, true);
            assert_ne!(p, orig);
            apply_mask(&m, &mut p, 1, false);
            assert_eq!(p, orig, "first {first:#x}");
        }
    }

    #[test]
    fn token_aead_roundtrip() {
        use crypto::HandshakeTokenKey;
        let k = TokenKey::random();
        let a = k.aead_from_hkdf(b"random");
        let mut d = b"token body".to_vec();
        a.seal(&mut d, b"aad").unwrap();
        let mut f = d.clone();
        assert_eq!(&*a.open(&mut d, b"aad").unwrap(), b"token body");
        f[0] ^= 1;
        assert!(a.open(&mut f, b"aad").is_err());
        assert!(k
            .aead_from_hkdf(b"other")
            .open(&mut d.clone(), b"aad")
            .is_err());
    }

    #[test]
    fn hmac_verify() {
        use crypto::HmacKey as _;
        let k = HmacKey::random();
        let mut s = [0u8; 32];
        k.sign(b"x", &mut s);
        assert!(k.verify(b"x", &s).is_ok());
        assert!(k.verify(b"y", &s).is_err());
    }
}
