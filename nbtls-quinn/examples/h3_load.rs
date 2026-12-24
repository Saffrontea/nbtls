//! Many HTTP/3 streams over one QUIC connection (quinn on nbtls), for
//! multiplexing, large transfers, stream cancellation and head-of-line tests.
//!
//!     h3_load HOST [-t SECS] [-n STREAMS] [-p PATH]... [--post BYTES]
//!             [--cancel K] [--big PATH [--after MS]]
//!
//! - `-n` streams run concurrently; they take the `-p` paths in turn
//!   (default `/`).
//! - `--post BYTES`: each stream POSTs that many bytes (16 KiB DATA frames).
//! - `--cancel K`: the first K streams stop reading after their first DATA
//!   chunk (STOP_SENDING); the others must still finish.
//! - `--big PATH`: one large GET first; the `-n` streams start `--after` ms
//!   later (default 300) while it is still running, so their latency shows
//!   whether a busy stream holds them up.
//!
//! One line per stream, then a summary. A stream whose body is shorter than
//! its Content-Length is reported as `SHORT`. Exit 1 if any non-cancelled
//! stream failed or was short.

use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use openssl::ssl::{SslContext, SslMethod, SslVerifyMode, SslVersion};

type Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Opts {
    host: String,
    secs: u64,
    n: usize,
    paths: Vec<String>,
    post: Option<usize>,
    cancel: usize,
    big: Option<String>,
    after: u64,
}

fn opts() -> Opts {
    let mut a = std::env::args().skip(1);
    let host = a.next().expect("usage: h3_load HOST [-t SECS] [-n STREAMS] [-p PATH]... [--post BYTES] [--cancel K] [--big PATH [--after MS]]");
    let mut o = Opts {
        host,
        secs: 60,
        n: 1,
        paths: Vec::new(),
        post: None,
        cancel: 0,
        big: None,
        after: 300,
    };
    while let Some(f) = a.next() {
        let mut v = || a.next().unwrap_or_else(|| panic!("{f} needs a value"));
        match f.as_str() {
            "-t" => o.secs = v().parse().unwrap(),
            "-n" => o.n = v().parse().unwrap(),
            "-p" => o.paths.push(v()),
            "--post" => o.post = Some(v().parse().unwrap()),
            "--cancel" => o.cancel = v().parse().unwrap(),
            "--big" => o.big = Some(v()),
            "--after" => o.after = v().parse().unwrap(),
            _ => panic!("unknown option {f}"),
        }
    }
    if o.paths.is_empty() {
        o.paths.push("/".into());
    }
    o
}

#[derive(Default)]
struct Res {
    label: String,
    status: u16,
    bytes: u64,
    expect: Option<u64>,
    ttfb_ms: u128,
    ms: u128,
    cancelled: bool,
    err: Option<String>,
}

async fn stream(
    mut send: Send,
    host: String,
    path: String,
    post: Option<usize>,
    cancel: bool,
    t0: Instant,
) -> Res {
    let mut r = Res {
        label: path.clone(),
        cancelled: cancel,
        ..Default::default()
    };
    let start = Instant::now();
    let res: Result<(), String> = async {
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
            let chunk = Bytes::from(vec![b'z'; 16 * 1024]);
            let mut left = n;
            while left > 0 {
                let k = left.min(chunk.len());
                s.send_data(chunk.slice(..k))
                    .await
                    .map_err(|e| e.to_string())?;
                left -= k;
            }
        }
        s.finish().await.map_err(|e| e.to_string())?;
        let resp = s.recv_response().await.map_err(|e| e.to_string())?;
        r.status = resp.status().as_u16();
        r.expect = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        r.ttfb_ms = start.elapsed().as_millis();
        while let Some(mut b) = s.recv_data().await.map_err(|e| e.to_string())? {
            r.bytes += b.remaining() as u64;
            b.advance(b.remaining());
            if cancel {
                s.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Ok(());
            }
        }
        Ok(())
    }
    .await;
    r.err = res.err();
    r.ms = start.elapsed().as_millis();
    let _ = t0;
    r
}

fn mb(b: u64) -> f64 {
    b as f64 / 1e6
}

#[tokio::main]
async fn main() {
    let o = opts();
    let addr = (o.host.as_str(), 443)
        .to_socket_addrs()
        .expect("resolve")
        .find(|a| a.is_ipv4())
        .expect("no IPv4 address");
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_default_verify_paths().unwrap();
    b.set_verify(SslVerifyMode::PEER);
    b.set_alpn_protos(b"\x02h3").unwrap();
    let mut ep = quinn::Endpoint::new(
        nbtls_quinn::endpoint_config(),
        None,
        UdpSocket::bind("0.0.0.0:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let mut cfg = nbtls_quinn::client_config(b.build()).unwrap();
    let mut tc = quinn::TransportConfig::default();
    tc.max_concurrent_bidi_streams(1000u32.into());
    cfg.transport_config(Arc::new(tc));
    ep.set_default_client_config(cfg);

    let t0 = Instant::now();
    let c = match tokio::time::timeout(Duration::from_secs(10), ep.connect(addr, &o.host).unwrap())
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            println!("fail {}: {e}", o.host);
            std::process::exit(1);
        }
        Err(_) => {
            println!("fail {}: no handshake", o.host);
            std::process::exit(1);
        }
    };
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
    println!(
        "connected {} {addr} in {} ms, issuer=[{issuer}]",
        o.host,
        t0.elapsed().as_millis()
    );
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(c.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let run = async {
        let t = Instant::now();
        let big = o
            .big
            .clone()
            .map(|p| tokio::spawn(stream(send.clone(), o.host.clone(), p, None, false, t)));
        if big.is_some() {
            tokio::time::sleep(Duration::from_millis(o.after)).await;
        }
        let tasks: Vec<_> = (0..o.n)
            .map(|i| {
                let p = o.paths[i % o.paths.len()].replace("{i}", &i.to_string());
                tokio::spawn(stream(
                    send.clone(),
                    o.host.clone(),
                    p,
                    o.post,
                    i < o.cancel,
                    t,
                ))
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        let big = match big {
            Some(b) => Some(b.await.unwrap()),
            None => None,
        };
        (out, big, t.elapsed())
    };
    let (out, big, wall) = match tokio::time::timeout(Duration::from_secs(o.secs), run).await {
        Ok(r) => r,
        Err(_) => {
            println!("fail: not done in {} s", o.secs);
            std::process::exit(1);
        }
    };

    let mut bad = 0;
    let show = |tag: &str, r: &Res| {
        let short = r.expect.is_some_and(|e| e != r.bytes) && !r.cancelled;
        println!(
            "{tag} {} status={} bytes={} ttfb={}ms total={}ms{}{}{}",
            r.label,
            r.status,
            r.bytes,
            r.ttfb_ms,
            r.ms,
            if r.cancelled { " cancelled" } else { "" },
            if short {
                format!(" SHORT(expected {})", r.expect.unwrap())
            } else {
                String::new()
            },
            r.err
                .as_deref()
                .map(|e| format!(" error=[{e}]"))
                .unwrap_or_default()
        );
        short || (r.err.is_some() && !r.cancelled)
    };
    if let Some(b) = &big {
        bad += show("big   ", b) as usize;
    }
    let verbose = out.len() <= 20;
    for (i, r) in out.iter().enumerate() {
        let failed = if verbose {
            show(&format!("s{i:<4}"), r)
        } else {
            r.expect.is_some_and(|e| e != r.bytes) && !r.cancelled
                || (r.err.is_some() && !r.cancelled)
        };
        if failed && !verbose {
            show(&format!("s{i:<4}"), r);
        }
        bad += failed as usize;
    }
    let total: u64 = out.iter().map(|r| r.bytes).sum::<u64>() + big.as_ref().map_or(0, |b| b.bytes);
    let up = o.post.unwrap_or(0) as u64 * out.len() as u64;
    let done: Vec<u128> = out.iter().filter(|r| !r.cancelled).map(|r| r.ms).collect();
    let mut statuses: std::collections::BTreeMap<u16, usize> = Default::default();
    for r in &out {
        *statuses.entry(r.status).or_default() += 1;
    }
    println!(
        "summary streams={} failed={bad} statuses={statuses:?} down={:.1}MB up={:.1}MB wall={}ms down_rate={:.1}MB/s stream_ms min={} max={} rtt={:?} lost_packets={}",
        out.len(),
        mb(total),
        mb(up),
        wall.as_millis(),
        mb(total) / wall.as_secs_f64(),
        done.iter().min().copied().unwrap_or(0),
        done.iter().max().copied().unwrap_or(0),
        c.rtt(),
        c.stats().path.lost_packets,
    );
    drive.abort();
    c.close(0u32.into(), b"");
    ep.wait_idle().await;
    std::process::exit((bad > 0) as i32);
}
