//! Try a QUIC handshake (ALPN h3) with a real server through quinn on nbtls.
//!
//!     quic_probe HOST [PORT] [TIMEOUT_SECS] [PATH [POST_BYTES]]
//!
//! With PATH, also an HTTP/3 GET of it (status, response bytes, and the
//! certificate issuer, which tells an inspected connection from a direct one);
//! with POST_BYTES, a POST of that many bytes instead. The start of the
//! response body is printed (`head=`), and a redirect's Location.
//! Verifies the server against the system trust store (OpenSSL's default
//! paths). Prints one line: `ok ...` or `fail ...`; exit status 0 / 1.

use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openssl::ssl::{SslContext, SslMethod, SslVerifyMode, SslVersion};

#[tokio::main]
async fn main() {
    let mut a = std::env::args().skip(1);
    let host = a
        .next()
        .expect("usage: quic_probe HOST [PORT] [TIMEOUT_SECS]");
    let port: u16 = a.next().map(|p| p.parse().expect("port")).unwrap_or(443);
    let secs: u64 = a.next().map(|p| p.parse().expect("timeout")).unwrap_or(5);
    let path = a.next();
    let post: Option<usize> = a.next().map(|n| n.parse().expect("post bytes"));
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .expect("resolve")
        .find(|a| a.is_ipv4())
        .expect("no IPv4 address");

    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_default_verify_paths().unwrap();
    b.set_verify(SslVerifyMode::PEER);
    b.set_alpn_protos(b"\x02h3").unwrap();
    let cfg = nbtls_quinn::client_config(b.build()).unwrap();
    let mut ep = quinn::Endpoint::new(
        nbtls_quinn::endpoint_config(),
        None,
        UdpSocket::bind("0.0.0.0:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    ep.set_default_client_config(cfg);

    let t = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(secs), async {
        ep.connect(addr, &host)
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())
    })
    .await;
    match r {
        Ok(Ok(c)) => {
            let alpn = c
                .handshake_data()
                .and_then(|h| h.downcast::<nbtls_quinn::HandshakeData>().ok())
                .and_then(|h| h.protocol.clone());
            let issuer = c
                .peer_identity()
                .and_then(|i| i.downcast::<Vec<Vec<u8>>>().ok())
                .and_then(|chain| {
                    chain
                        .first()
                        .and_then(|d| openssl::x509::X509::from_der(d).ok())
                })
                .map(|x| {
                    x.issuer_name()
                        .entries()
                        .filter_map(|e| e.data().to_string().ok())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let get = match &path {
                Some(p) => match tokio::time::timeout(
                    Duration::from_secs(secs),
                    get(c.clone(), &host, p, post),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => format!("get={p} error: {e}"),
                    Err(_) => format!("get={p} timeout"),
                },
                // keep it up a moment: the server's post-handshake packets come through as well
                None => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    String::new()
                }
            };
            let s = c.stats();
            println!(
                "ok {host} {addr} {} ms alpn={} rtt={:?} rx_datagrams={} issuer=[{issuer}] {get}",
                t.elapsed().as_millis(),
                alpn.map(|p| String::from_utf8_lossy(&p).into_owned())
                    .unwrap_or_default(),
                c.rtt(),
                s.udp_rx.datagrams
            );
            c.close(0u32.into(), b"");
            ep.wait_idle().await;
        }
        Ok(Err(e)) => {
            println!("fail {host} {addr} {} ms: {e}", t.elapsed().as_millis());
            std::process::exit(1);
        }
        Err(_) => {
            println!("fail {host} {addr}: no handshake in {secs} s");
            std::process::exit(1);
        }
    }
}

async fn get(
    c: quinn::Connection,
    host: &str,
    path: &str,
    post: Option<usize>,
) -> Result<String, String> {
    use bytes::Buf;
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(c))
        .await
        .map_err(|e| e.to_string())?;
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let uri = format!("https://{host}{path}");
    let req = match post {
        Some(n) => http::Request::post(uri)
            .header("content-type", "application/octet-stream")
            .header("content-length", n),
        None => http::Request::get(uri),
    };
    let mut s = send
        .send_request(req.body(()).unwrap())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(n) = post {
        // in a few DATA frames
        let body: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
        for chunk in body.chunks(16 * 1024) {
            s.send_data(bytes::Bytes::copy_from_slice(chunk))
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    s.finish().await.map_err(|e| e.to_string())?;
    let resp = s.recv_response().await.map_err(|e| e.to_string())?;
    let mut n = 0;
    let mut head = Vec::new();
    let mut err = String::new();
    loop {
        match s.recv_data().await {
            Ok(Some(mut b)) => {
                n += b.remaining();
                let take = b.remaining().min(160usize.saturating_sub(head.len()));
                head.extend_from_slice(&b.copy_to_bytes(take));
            }
            Ok(None) => break,
            Err(e) => {
                err = format!(" body_error=[{e}]");
                break;
            }
        }
    }
    drive.abort();
    let loc = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|l| format!(" location={l}"))
        .unwrap_or_default();
    let head: String = String::from_utf8_lossy(&head)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let m = if post.is_some() { "post" } else { "get" };
    Ok(format!(
        "{m}={path} status={} bytes={n}{loc}{err} head=[{head}]",
        resp.status()
    ))
}
