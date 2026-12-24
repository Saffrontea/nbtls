// SPDX-License-Identifier: BSD-2-Clause
//! Shared helpers: real TCP sockets, real libssl, socket BIO (SSL_set_fd).
#![allow(dead_code)]

use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;

use foreign_types::ForeignTypeRef;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions, SslRef, SslVerifyMode,
    SslVersion,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use openssl_sys as ffi;

extern "C" {
    // not exported by openssl-sys
    pub fn SSL_set_fd(ssl: *mut ffi::SSL, fd: libc::c_int) -> libc::c_int;
    pub fn SSL_up_ref(ssl: *mut ffi::SSL) -> libc::c_int;
    pub fn ERR_peek_error() -> libc::c_ulong;
    pub fn SSL_key_update(ssl: *mut ffi::SSL, updatetype: libc::c_int) -> libc::c_int;
    pub fn SSL_renegotiate(ssl: *mut ffi::SSL) -> libc::c_int;
}

pub const SSL_KEY_UPDATE_NOT_REQUESTED: libc::c_int = 0;
pub const SSL_KEY_UPDATE_REQUESTED: libc::c_int = 1;

/// Values from <openssl/ssl.h>, <openssl/bio.h> (checked against the headers
/// on FreeBSD 15.1 / OpenSSL 3.5; nbtls itself takes them from the headers).
pub const SSL_OP_ENABLE_KTLS: u64 = 0x8;
pub const BIO_CTRL_GET_KTLS_SEND: libc::c_int = 73;
pub const BIO_CTRL_GET_KTLS_RECV: libc::c_int = 76;

/// Fixed socket buffer size for every test connection. Setting it turns off
/// receive/send autotuning (FreeBSD: up to 8 MiB each), which matters because
/// many tests have a peer that does not read: a socket buffer may pin up to
/// sockbuf_waste_factor (8) x its size in mbufs, and with small TLS records the
/// mbuf count is far above the byte count. Autotuned, one such test exhausted
/// kern.ipc.nmbufs on a FreeBSD VM and took the whole host's networking down
/// (shared kernel; jails do not isolate it). 64 KiB caps it at 512 KiB/socket.
pub const SOCKBUF: libc::c_int = 64 << 10;

fn set_buf(fd: i32, opt: libc::c_int, bytes: libc::c_int) {
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&bytes as *const libc::c_int).cast(),
            4,
        )
    };
    assert_eq!(r, 0, "setsockopt");
}

pub fn tcp_pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    // accepted sockets inherit the listener's buffer sizes (set before the handshake)
    set_buf(l.as_raw_fd(), libc::SO_RCVBUF, SOCKBUF);
    set_buf(l.as_raw_fd(), libc::SO_SNDBUF, SOCKBUF);
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, _) = l.accept().unwrap();
    for sock in [&s, &c] {
        set_buf(sock.as_raw_fd(), libc::SO_RCVBUF, SOCKBUF);
        set_buf(sock.as_raw_fd(), libc::SO_SNDBUF, SOCKBUF);
        sock.set_nodelay(true).unwrap();
    }
    (s, c)
}

pub fn cert() -> (PKey<Private>, X509) {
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
    (key, b.build())
}

#[derive(Clone, Copy, Default)]
pub struct Opts {
    pub ktls: bool,
    pub partial: bool,
    pub moving: bool,
    pub ignore_unexpected_eof: bool,
    /// TLS 1.2 only (default: TLS 1.3 only)
    pub tls12: bool,
}

fn apply(b: &mut SslContextBuilder, o: Opts) {
    let mut m = SslMode::empty();
    if o.partial {
        m |= SslMode::ENABLE_PARTIAL_WRITE;
    }
    if o.moving {
        m |= SslMode::ACCEPT_MOVING_WRITE_BUFFER;
    }
    b.set_mode(m);
    let mut opt = SslOptions::empty();
    if o.ktls {
        opt |= SslOptions::from_bits_retain(SSL_OP_ENABLE_KTLS);
    }
    if o.ignore_unexpected_eof {
        opt |= SslOptions::IGNORE_UNEXPECTED_EOF;
    }
    b.set_options(opt);
    let v = if o.tls12 {
        SslVersion::TLS1_2
    } else {
        SslVersion::TLS1_3
    };
    b.set_min_proto_version(Some(v)).unwrap();
    b.set_max_proto_version(Some(v)).unwrap();
}

pub fn server_ctx(o: Opts) -> SslContext {
    let (key, cert) = cert();
    let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
    b.set_private_key(&key).unwrap();
    b.set_certificate(&cert).unwrap();
    apply(&mut b, o);
    b.build()
}

pub fn client_ctx(o: Opts) -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    apply(&mut b, o);
    b.build()
}

/// SSL on a socket BIO for `sock`.
pub fn socket_ssl(ctx: &SslContext, sock: &TcpStream) -> Ssl {
    let ssl = Ssl::new(ctx).unwrap();
    assert_eq!(unsafe { SSL_set_fd(ssl.as_ptr(), sock.as_raw_fd()) }, 1);
    ssl
}

pub fn get_error(ssl: &SslRef, ret: libc::c_int) -> libc::c_int {
    unsafe { ffi::SSL_get_error(ssl.as_ptr(), ret) }
}

/// Blocking handshake on both ends (server on a thread). Sockets are blocking.
pub struct Pair {
    pub server: Ssl,
    pub server_sock: TcpStream,
    pub client: Ssl,
    pub client_sock: TcpStream,
}

pub fn handshake(so: Opts, co: Opts) -> Pair {
    let (ss, cs) = tcp_pair();
    let server = socket_ssl(&server_ctx(so), &ss);
    let client = socket_ssl(&client_ctx(co), &cs);
    let t = std::thread::spawn(move || {
        let mut server = server;
        server.set_accept_state();
        let r = unsafe { ffi::SSL_do_handshake(server.as_ptr()) };
        assert_eq!(
            r,
            1,
            "server handshake: {}",
            openssl::error::ErrorStack::get()
        );
        (server, ss)
    });
    let mut client = client;
    client.set_connect_state();
    let r = unsafe { ffi::SSL_do_handshake(client.as_ptr()) };
    assert_eq!(
        r,
        1,
        "client handshake: {}",
        openssl::error::ErrorStack::get()
    );
    let (server, server_sock) = t.join().unwrap();
    Pair {
        server,
        server_sock,
        client,
        client_sock: cs,
    }
}

pub fn write_ex(ssl: &SslRef, buf: &[u8]) -> (libc::c_int, usize) {
    let mut n = 0usize;
    let r = unsafe { ffi::SSL_write_ex(ssl.as_ptr(), buf.as_ptr().cast(), buf.len(), &mut n) };
    (r, n)
}

pub fn read_ex(ssl: &SslRef, buf: &mut [u8]) -> (libc::c_int, usize) {
    let mut n = 0usize;
    let r = unsafe { ffi::SSL_read_ex(ssl.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), &mut n) };
    (r, n)
}

/// Read until `want` bytes arrived (blocking socket).
pub fn read_exact(ssl: &SslRef, want: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(want);
    let mut buf = vec![0u8; 64 << 10];
    while out.len() < want {
        let (r, n) = read_ex(ssl, &mut buf);
        assert_eq!(
            r,
            1,
            "read_exact: err {} {}",
            get_error(ssl, r),
            openssl::error::ErrorStack::get()
        );
        out.extend_from_slice(&buf[..n]);
    }
    out
}

pub fn set_sndbuf(s: &TcpStream, bytes: libc::c_int) {
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&bytes as *const libc::c_int).cast(),
            4,
        )
    };
    assert_eq!(r, 0);
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

// ---- post-quantum certificates (OpenSSL ≥ 3.5) ----

extern "C" {
    fn EVP_PKEY_Q_keygen(
        libctx: *mut libc::c_void,
        propq: *const libc::c_char,
        type_: *const libc::c_char,
        ...
    ) -> *mut ffi::EVP_PKEY;
}

/// A private key of `alg`: "EC" (P-256) or an OpenSSL key type name such as
/// "ML-DSA-65" or "SLH-DSA-SHA2-128s".
pub fn keygen(alg: &str) -> PKey<Private> {
    if alg == "EC" {
        return PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
    }
    let name = std::ffi::CString::new(alg).unwrap();
    let p = unsafe { EVP_PKEY_Q_keygen(std::ptr::null_mut(), std::ptr::null(), name.as_ptr()) };
    assert!(
        !p.is_null(),
        "keygen {alg}: {}",
        openssl::error::ErrorStack::get()
    );
    unsafe { <PKey<Private> as foreign_types::ForeignType>::from_ptr(p) }
}

/// Certificate for `subject`'s public key, issued by `issuer_cn` and signed
/// with `signer` (EC: SHA-256; ML-DSA / SLH-DSA: no digest). Complete enough
/// for a strict verifier (webpki): v3, positive serial, basicConstraints, and
/// for the leaf a DNS subjectAltName `localhost`.
fn issue(
    cn: &str,
    subject: &PKey<Private>,
    issuer_cn: &str,
    signer: &PKey<Private>,
    signer_alg: &str,
    ca: bool,
) -> X509 {
    let name = |cn: &str| {
        let mut n = X509NameBuilder::new().unwrap();
        n.append_entry_by_text("CN", cn).unwrap();
        n.build()
    };
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name(cn)).unwrap();
    b.set_issuer_name(&name(issuer_cn)).unwrap();
    b.set_pubkey(subject).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let mut serial = openssl::bn::BigNum::new().unwrap();
    serial.rand(64, openssl::bn::MsbOption::ONE, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
    if ca {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
    } else {
        b.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(san).unwrap();
    }
    let x = b.build();
    let md = if signer_alg == "EC" {
        unsafe { ffi::EVP_sha256() }
    } else {
        std::ptr::null()
    };
    let r = unsafe {
        ffi::X509_sign(
            foreign_types::ForeignType::as_ptr(&x),
            foreign_types::ForeignType::as_ptr(signer),
            md,
        )
    };
    assert!(
        r > 0,
        "X509_sign {signer_alg}: {}",
        openssl::error::ErrorStack::get()
    );
    x
}

/// Leaf (key `leaf_alg`) issued by a self-signed CA (key `ca_alg`).
pub struct Chain {
    pub leaf_alg: &'static str,
    pub ca_alg: &'static str,
    pub key: PKey<Private>,
    pub leaf: X509,
    pub ca: X509,
}

impl Chain {
    pub fn new(leaf_alg: &'static str, ca_alg: &'static str) -> Chain {
        let ca_key = keygen(ca_alg);
        let ca = issue("pq ca", &ca_key, "pq ca", &ca_key, ca_alg, true);
        let key = keygen(leaf_alg);
        let leaf = issue("localhost", &key, "pq ca", &ca_key, ca_alg, false);
        Chain {
            leaf_alg,
            ca_alg,
            key,
            leaf,
            ca,
        }
    }
    pub fn name(&self) -> String {
        format!("{}/{}", self.leaf_alg, self.ca_alg)
    }
    /// DER sizes, leaf first.
    pub fn der_lens(&self) -> [usize; 2] {
        [
            self.leaf.to_der().unwrap().len(),
            self.ca.to_der().unwrap().len(),
        ]
    }
    /// Present this chain (leaf + CA) from `b`.
    pub fn install(&self, b: &mut SslContextBuilder) {
        b.set_private_key(&self.key).unwrap();
        b.set_certificate(&self.leaf).unwrap();
        b.add_extra_chain_cert(self.ca.clone()).unwrap();
    }
}

pub const SSL_CTRL_SET_MAX_CERT_LIST: libc::c_int = 51;
pub const SSL_VERIFY_POST_HANDSHAKE: i32 = 0x08;

/// SSL_CTX_set_max_cert_list (a macro in ssl.h)
pub fn set_max_cert_list(b: &mut SslContextBuilder, n: usize) {
    unsafe {
        ffi::SSL_CTX_ctrl(
            b.as_ptr(),
            SSL_CTRL_SET_MAX_CERT_LIST,
            n as libc::c_long,
            std::ptr::null_mut(),
        )
    };
}
