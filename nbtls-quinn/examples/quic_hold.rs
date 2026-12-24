//! Open N QUIC connections (ALPN h3) at once, hold them idle, then close.
//!
//!     quic_hold ADDR SNI N HOLD_SECS [TIMEOUT_SECS]
//!
//! For a gateway's per-connection resources, not an origin's: ADDR need not
//! exist (a transparent proxy takes UDP/443 whatever the destination) and no
//! request is sent, so nothing goes past the proxy. Each connection has its
//! own UDP socket (the proxy keys a flow by client address). Verifies the
//! server against the system trust store. Prints the handshake outcome per
//! connection count, handshake times, and how many were still up after
//! HOLD_SECS (an idle close by the server shows here). Exit status 0 when
//! every connection came up and stayed up.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openssl::ssl::{SslContext, SslMethod, SslVerifyMode, SslVersion};

#[tokio::main]
async fn main() {
    let usage = "usage: quic_hold ADDR SNI N HOLD_SECS [TIMEOUT_SECS]";
    let mut a = std::env::args().skip(1);
    let ip: std::net::IpAddr = a.next().expect(usage).parse().expect("ADDR: an IP address");
    let sni = a.next().expect(usage);
    let n: usize = a.next().expect(usage).parse().expect("N");
    let hold: u64 = a.next().expect(usage).parse().expect("HOLD_SECS");
    let secs: u64 = a
        .next()
        .map(|s| s.parse().expect("TIMEOUT_SECS"))
        .unwrap_or(10);
    let addr = SocketAddr::new(ip, 443);

    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_default_verify_paths().unwrap();
    b.set_verify(SslVerifyMode::PEER);
    b.set_alpn_protos(b"\x02h3").unwrap();
    let ctx = b.build();

    let t0 = Instant::now();
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let (ctx, sni) = (ctx.clone(), sni.clone());
            tokio::spawn(async move {
                let mut ep = quinn::Endpoint::new(
                    nbtls_quinn::endpoint_config(),
                    None,
                    UdpSocket::bind("0.0.0.0:0").unwrap(),
                    Arc::new(quinn::TokioRuntime),
                )
                .unwrap();
                ep.set_default_client_config(nbtls_quinn::client_config(ctx).unwrap());
                let t = Instant::now();
                let r = tokio::time::timeout(Duration::from_secs(secs), async {
                    ep.connect(addr, &sni)
                        .map_err(|e| e.to_string())?
                        .await
                        .map_err(|e| e.to_string())
                })
                .await;
                let c = match r {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => return (Err(e), ep),
                    Err(_) => return (Err(format!("no handshake in {secs} s")), ep),
                };
                let hs = t.elapsed();
                // hold idle until the common deadline
                let until = t0 + Duration::from_secs(secs + hold);
                let alive = tokio::select! {
                    _ = tokio::time::sleep_until(until.into()) => true,
                    _ = c.closed() => false,
                };
                c.close(0u32.into(), b"");
                (Ok((hs, alive)), ep)
            })
        })
        .collect();

    let mut ok = Vec::new();
    let mut fail: std::collections::BTreeMap<String, usize> = Default::default();
    let mut eps = Vec::new();
    for t in tasks {
        let (r, ep) = t.await.unwrap();
        eps.push(ep);
        match r {
            Ok(x) => ok.push(x),
            Err(e) => *fail.entry(e).or_default() += 1,
        }
    }
    for ep in &eps {
        ep.wait_idle().await;
    }
    let mut hs: Vec<u128> = ok.iter().map(|(d, _)| d.as_millis()).collect();
    hs.sort_unstable();
    let q = |p: usize| {
        hs.get((hs.len().saturating_sub(1)) * p / 100)
            .copied()
            .unwrap_or(0)
    };
    let alive = ok.iter().filter(|(_, a)| *a).count();
    println!("sni={sni} addr={addr} n={n} up={} held={alive} hold={hold}s handshake_ms p50={} p90={} max={}", ok.len(), q(50), q(90), q(100));
    for (e, k) in &fail {
        println!("fail x{k}: {e}");
    }
    std::process::exit(if ok.len() == n && alive == n { 0 } else { 1 });
}
