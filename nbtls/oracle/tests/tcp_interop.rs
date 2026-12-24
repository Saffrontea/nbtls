// SPDX-License-Identifier: BSD-2-Clause
//! nbtls (TCP, nbtls.h) against the oracle: rustls on aws-lc-rs over real
//! sockets, nbtls in both roles. Verdicts are the oracle's: the group it
//! negotiated, whether it saw a HelloRetryRequest, the peer chain it verified
//! (webpki, ML-DSA in aws-lc), the bytes it received, and how the stream
//! ended (close_notify vs. truncation). nbtls's side is asked the same
//! questions through its own SSL (read-only, O4) and must agree.
//!
//! Budget (FreeBSD test host, see VERIFICATION.md): cases run one after another per
//! test, each holds at most 2 × 64 KiB in flight in records of up to 16 KiB.

#[path = "../../conformance/tests/common/mod.rs"]
mod common;
mod oracle;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use common::{tcp_pair, Chain};
use foreign_types::ForeignTypeRef;
use nbtls_conformance::sys::*;
use nbtls_conformance::{drive_with, status_name, Waiter};
use openssl::ssl::Ssl;
use oracle::*;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, HandshakeKind, ServerConnection, StreamOwned};

const T: Duration = Duration::from_secs(20);
const ECHO: usize = 64 * 1024;

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// The nbtls end: session, the caller's SSL reference, the socket.
struct Nb {
    s: *mut nbtls_session,
    ssl: Ssl,
    sock: TcpStream,
    w: Waiter,
}

impl Drop for Nb {
    fn drop(&mut self) {
        unsafe { nbtls_free(self.s) };
    }
}

impl Nb {
    fn new(ssl: Ssl, sock: TcpStream, server: bool) -> Nb {
        sock.set_nonblocking(true).unwrap();
        let s = unsafe {
            nbtls_new(
                ssl.as_ptr().cast(),
                sock.as_raw_fd(),
                if server {
                    NBTLS_ROLE_SERVER
                } else {
                    NBTLS_ROLE_CLIENT
                },
                0,
            )
        };
        assert!(!s.is_null());
        Nb {
            s,
            ssl,
            sock,
            w: Waiter::from_env(),
        }
    }
    fn drive(&mut self, f: impl FnMut() -> libc::c_int) -> libc::c_int {
        let fd = self.sock.as_raw_fd();
        drive_with(&mut self.w, fd, T, f)
    }
    fn err(&self) -> String {
        let mut b = [0u8; NBTLS_ERROR_MAX as usize];
        let n = unsafe { nbtls_last_error(self.s, b.as_mut_ptr().cast(), b.len()) };
        String::from_utf8_lossy(&b[..n]).into_owned()
    }
    fn handshake(&mut self) -> libc::c_int {
        let s = self.s;
        self.drive(|| unsafe { nbtls_handshake(s) })
    }
    /// Read until `want` bytes or a non-OK status.
    fn read_n(&mut self, want: usize) -> (Vec<u8>, libc::c_int) {
        let s = self.s;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 16384];
        while out.len() < want {
            let mut n = 0usize;
            let st = self.drive(|| unsafe { nbtls_read(s, buf.as_mut_ptr(), buf.len(), &mut n) });
            if st != NBTLS_OK {
                return (out, st);
            }
            out.extend_from_slice(&buf[..n]);
        }
        (out, NBTLS_OK)
    }
    fn write_all(&mut self, mut d: &[u8]) {
        let s = self.s;
        while !d.is_empty() {
            let mut n = 0usize;
            let st = self.drive(|| unsafe { nbtls_write(s, d.as_ptr(), d.len(), &mut n) });
            assert_eq!(
                st,
                NBTLS_OK,
                "nbtls_write: {} {}",
                status_name(st),
                self.err()
            );
            d = &d[n..];
        }
    }
    fn shutdown(&mut self) -> libc::c_int {
        let s = self.s;
        self.drive(|| unsafe { nbtls_shutdown(s) })
    }
}

/// What the oracle saw on its side of one connection.
#[derive(Debug)]
struct Seen {
    group: Option<String>,
    kind: Option<HandshakeKind>,
    peer_chain: usize,
    /// the echo came back equal
    echo_ok: bool,
    /// after nbtls's shutdown: read returned Ok(0) (close_notify), not an error
    clean_eof: bool,
}

/// How the oracle ends the connection after the echo and nbtls's close.
#[derive(Clone, Copy, PartialEq, Debug)]
enum End {
    /// the oracle sends its close_notify too
    CloseNotify,
    /// the oracle drops TCP without close_notify (nbtls must report TRUNCATED)
    Truncate,
}

/// The oracle's script, either role: handshake, KeyUpdate, send `ECHO` bytes,
/// read them back (nbtls echoes), another KeyUpdate in the middle of the
/// second half, then wait for nbtls's close_notify and end as `end` says.
fn oracle_run<C, S>(mut st: StreamOwned<C, TcpStream>, end: End) -> Seen
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<S>>,
    S: rustls::SideData,
{
    st.sock.set_read_timeout(Some(T)).unwrap();
    while st.conn.is_handshaking() {
        st.conn.complete_io(&mut st.sock).expect("oracle handshake");
    }
    let group = st
        .conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let kind = st.conn.handshake_kind();
    let peer_chain = st.conn.peer_certificates().map_or(0, |c| c.len());
    let data = pattern(ECHO, 7);
    st.conn.refresh_traffic_keys().expect("KeyUpdate");
    st.write_all(&data[..ECHO / 2]).unwrap();
    let mut back = vec![0u8; ECHO];
    st.read_exact(&mut back[..ECHO / 4]).unwrap();
    st.conn.refresh_traffic_keys().expect("KeyUpdate");
    st.write_all(&data[ECHO / 2..]).unwrap();
    st.flush().unwrap();
    st.read_exact(&mut back[ECHO / 4..]).unwrap();
    let echo_ok = back == data;
    let mut one = [0u8; 1];
    let clean_eof = matches!(st.read(&mut one), Ok(0));
    match end {
        End::CloseNotify => {
            st.conn.send_close_notify();
            let _ = st.conn.complete_io(&mut st.sock);
        }
        End::Truncate => {}
    }
    Seen {
        group,
        kind,
        peer_chain,
        echo_ok,
        clean_eof,
    }
}

/// nbtls's script: handshake, echo `ECHO` bytes, shutdown, then read the end.
/// Returns (negotiated group, G1 codepoint, peer verified, status of the final read).
fn nbtls_run(nb: &mut Nb) -> (Option<String>, u16, bool, libc::c_int) {
    assert_eq!(unsafe { nbtls_group(nb.s) }, 0, "G1 before the handshake");
    assert_eq!(nb.handshake(), NBTLS_OK, "nbtls handshake: {}", nb.err());
    let group = nb_group(&nb.ssl);
    let id = unsafe { nbtls_group(nb.s) };
    let verified = nb_peer_verified(&nb.ssl);
    let mut got = 0;
    while got < ECHO {
        let (d, st) = nb.read_n((ECHO - got).min(16384));
        assert_eq!(st, NBTLS_OK, "nbtls read: {} {}", status_name(st), nb.err());
        nb.write_all(&d);
        got += d.len();
    }
    assert_eq!(nb.shutdown(), NBTLS_OK, "nbtls shutdown: {}", nb.err());
    let (rest, st) = nb.read_n(1);
    assert!(rest.is_empty());
    (group, id, verified, st)
}

struct Case {
    nb_server: bool,
    nb_groups: String,
    rl_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    sig: &'static str,
    end: End,
}

/// One connection; returns (oracle's view, nbtls's group, its codepoint, nbtls verified, final status).
fn run(c: &Case) -> (Seen, Option<String>, u16, bool, libc::c_int) {
    let nb_chain = Chain::new(c.sig, c.sig);
    let rl_chain_ = Chain::new(c.sig, c.sig);
    let (ns, os) = tcp_pair();
    let p = Arc::new(provider(&c.rl_groups));
    let (certs, key) = rl_chain(&rl_chain_);
    let end = c.end;
    let oracle = if c.nb_server {
        let cfg = rustls::ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(rl_server_verifier(&nb_chain, &p))
            .with_client_auth_cert(certs, key)
            .expect("oracle client chain");
        let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
            .unwrap();
        std::thread::spawn(move || oracle_run(StreamOwned::new(conn, os), end))
    } else {
        let cfg = rustls::ServerConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(rl_client_verifier(&nb_chain, &p))
            .with_single_cert(certs, key)
            .expect("oracle server chain");
        let conn = ServerConnection::new(Arc::new(cfg)).unwrap();
        std::thread::spawn(move || oracle_run(StreamOwned::new(conn, os), end))
    };
    let mut ssl = Ssl::new(&nb_ctx(
        c.nb_server,
        &c.nb_groups,
        &nb_chain,
        &rl_chain_,
        |_| {},
    ))
    .unwrap();
    if !c.nb_server {
        nb_expect_host(&mut ssl);
    }
    let mut nb = Nb::new(ssl, ns, c.nb_server);
    let (g, id, v, st) = nbtls_run(&mut nb);
    drop(nb);
    let seen = oracle.join().expect("oracle thread");
    (seen, g, id, v, st)
}

fn check(c: &Case, want: &Group, want_kind: HandshakeKind) {
    let what = format!(
        "nbtls {} groups {} sig {} end {:?}",
        if c.nb_server { "server" } else { "client" },
        c.nb_groups,
        c.sig,
        c.end
    );
    let (seen, nb_g, nb_id, nb_v, st) = run(c);
    check_codepoint(nb_id, want, &what);
    let og = seen.group.clone().unwrap_or_default();
    assert_eq!(
        og,
        format!("{:?}", want.rl.name()),
        "{what}: oracle negotiated {og}"
    );
    assert!(
        nb_g.as_deref().is_some_and(|g| same(g, want)),
        "{what}: nbtls negotiated {nb_g:?}"
    );
    assert_eq!(seen.kind, Some(want_kind), "{what}");
    assert_eq!(seen.peer_chain, 2, "{what}: oracle verified the leaf + CA");
    assert!(nb_v, "{what}: nbtls side verified the oracle's chain");
    assert!(seen.echo_ok, "{what}: echo across two KeyUpdates");
    assert!(seen.clean_eof, "{what}: oracle saw close_notify");
    let want_st = if c.end == End::CloseNotify {
        NBTLS_EOF
    } else {
        NBTLS_TRUNCATED
    };
    assert_eq!(st, want_st, "{what}: nbtls end {}", status_name(st));
    println!("{what}: {og} {:?} ok", seen.kind.unwrap());
}

/// Every group × every certificate key, both roles, mutual authentication:
/// the oracle and nbtls agree on the group, each verifies the other's chain,
/// 64 KiB echo across two oracle KeyUpdates, close_notify both ways.
#[test]
fn tcp_groups_by_signatures() {
    for nb_server in [true, false] {
        for g in groups() {
            for sig in SIGS {
                let c = Case {
                    nb_server,
                    nb_groups: g.ossl.into(),
                    rl_groups: vec![g.rl],
                    sig,
                    end: End::CloseNotify,
                };
                check(&c, &g, HandshakeKind::Full);
            }
        }
    }
}

/// Defaults on both sides: OpenSSL 3.5 and rustls agree on X25519MLKEM768
/// without being told (each side's default list, nothing restricted).
#[test]
fn tcp_defaults_are_post_quantum() {
    let x = groups().into_iter().next().unwrap();
    assert_eq!(x.ossl, "X25519MLKEM768");
    for nb_server in [true, false] {
        let c = Case {
            nb_server,
            nb_groups: String::new(),
            rl_groups: rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
            sig: "ML-DSA-65",
            end: End::CloseNotify,
        };
        check(&c, &x, HandshakeKind::Full);
    }
}

/// HelloRetryRequest both ways: the client's first key share is X25519, the
/// server takes only SecP384r1MLKEM1024. The oracle sees the HRR.
#[test]
fn tcp_hello_retry_to_post_quantum() {
    use rustls::crypto::aws_lc_rs::kx_group as k;
    let want = groups()
        .into_iter()
        .find(|g| g.ossl == "SecP384r1MLKEM1024")
        .unwrap();
    // nbtls server, oracle client offering X25519 first
    let c = Case {
        nb_server: true,
        nb_groups: "SecP384r1MLKEM1024".into(),
        rl_groups: vec![k::X25519, k::SECP384R1MLKEM1024],
        sig: "ML-DSA-65",
        end: End::CloseNotify,
    };
    check(&c, &want, HandshakeKind::FullWithHelloRetryRequest);
    // nbtls client offering X25519 first, oracle server
    let c = Case {
        nb_server: false,
        nb_groups: "X25519:SecP384r1MLKEM1024".into(),
        rl_groups: vec![k::SECP384R1MLKEM1024],
        sig: "ML-DSA-65",
        end: End::CloseNotify,
    };
    check(&c, &want, HandshakeKind::FullWithHelloRetryRequest);
}

/// E2 against the oracle: it drops TCP without close_notify after nbtls's
/// close; nbtls reports TRUNCATED, never EOF. Both roles.
#[test]
fn tcp_truncation_is_not_eof() {
    let g = groups().into_iter().next().unwrap();
    for nb_server in [true, false] {
        let c = Case {
            nb_server,
            nb_groups: g.ossl.into(),
            rl_groups: vec![g.rl],
            sig: "ML-DSA-44",
            end: End::Truncate,
        };
        check(&c, &g, HandshakeKind::Full);
    }
}

/// Handshake only, nbtls as server: the oracle client trusts `trust` and
/// offers `rl_groups`. Returns (oracle's handshake result, nbtls's status).
fn handshake_only(
    nb_groups: &str,
    rl_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    nb_chain: &Chain,
    trust: &Chain,
) -> (Result<(), rustls::Error>, libc::c_int) {
    let rl_chain_ = Chain::new("ML-DSA-44", "ML-DSA-44");
    let (ns, os) = tcp_pair();
    let p = Arc::new(provider(&rl_groups));
    let (certs, key) = rl_chain(&rl_chain_);
    let cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(rl_server_verifier(trust, &p))
        .with_client_auth_cert(certs, key)
        .unwrap();
    let conn =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let t = std::thread::spawn(move || {
        let mut st = StreamOwned::new(conn, os);
        st.sock.set_read_timeout(Some(T)).unwrap();
        while st.conn.is_handshaking() {
            if let Err(e) = st.conn.complete_io(&mut st.sock) {
                return Err(
                    match e
                        .into_inner()
                        .and_then(|b| b.downcast::<rustls::Error>().ok())
                    {
                        Some(r) => *r,
                        None => rustls::Error::General("io".into()),
                    },
                );
            }
        }
        // the client finishes first in TLS 1.3; wait for the server's verdict
        let mut one = [0u8; 1];
        let _ = st.read(&mut one);
        Ok(())
    });
    let ssl = Ssl::new(&nb_ctx(true, nb_groups, nb_chain, &rl_chain_, |_| {})).unwrap();
    let mut nb = Nb::new(ssl, ns, true);
    let st = nb.handshake();
    drop(nb);
    (t.join().unwrap(), st)
}

/// The oracle's verdicts are live: a chain under a CA the oracle does not
/// trust is refused by the oracle (and nbtls's handshake fails with its
/// alert); with no common group nothing falls back silently: the handshake
/// fails on both sides.
#[test]
fn tcp_oracle_refuses() {
    use rustls::crypto::aws_lc_rs::kx_group as k;
    let mine = Chain::new("ML-DSA-65", "ML-DSA-65");
    let other = Chain::new("ML-DSA-65", "ML-DSA-65");
    let (rl, nb) = handshake_only("X25519MLKEM768", vec![k::X25519MLKEM768], &mine, &other);
    assert!(
        matches!(rl, Err(rustls::Error::InvalidCertificate(_))),
        "oracle: {rl:?}"
    );
    assert_ne!(nb, NBTLS_OK);
    println!("untrusted chain: oracle {rl:?}, nbtls {}", status_name(nb));
    let (rl, nb) = handshake_only("MLKEM1024", vec![k::X25519MLKEM768], &mine, &mine);
    assert!(rl.is_err(), "oracle: {rl:?}");
    assert_eq!(nb, NBTLS_ERROR);
    println!("no common group: oracle {rl:?}, nbtls {}", status_name(nb));
}
