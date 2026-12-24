//! A video player's traffic over HTTP/3 (quinn on nbtls), for testing a
//! proxy with streaming: HLS master playlist → best video variant + default
//! audio, segments fetched to keep a buffer ahead of a playhead that moves at
//! `--speed` times real time, a quality switch that abandons the segment in
//! flight, and a pause long enough for the QUIC connection to go idle.
//!
//!     h3_play MASTER_URL [--speed X] [--buffer SECS] [--switch-at K]
//!             [--pause-at K --pause SECS] [--same-port] [-t SECS]
//!
//! - `--switch-at K`: at video segment K, start it in the best variant, give
//!   up after `--abandon` ms (default 10; STOP_SENDING) and fetch it from the lowest one; back to
//!   the best at K+3 (what adaptive bitrate does on a throughput drop).
//! - `--pause-at K --pause SECS`: stop fetching (and playing) for SECS real
//!   seconds before segment K; a request that then finds the connection gone
//!   reconnects, like a player does.
//! - `--same-port`: reconnect from the same UDP port (default: a new
//!   endpoint, as browsers do).
//!
//! One line per segment, then a summary (startup, stalls, reconnects).
//! Exit 1 if a segment could not be fetched.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use openssl::ssl::{SslContext, SslMethod, SslVerifyMode, SslVersion};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Conn {
    ep: quinn::Endpoint,
    qc: quinn::Connection,
    send: Sender,
    drive: tokio::task::JoinHandle<()>,
}

struct Client {
    host: String,
    addr: SocketAddr,
    tls: SslContext,
    same_port: bool,
    conn: Option<Conn>,
    reconnects: u32,
}

impl Client {
    async fn connect(&mut self) -> Result<(), String> {
        let ep = match (self.same_port, self.conn.take()) {
            (true, Some(old)) => {
                old.drive.abort();
                old.ep
            }
            (_, old) => {
                if let Some(o) = old {
                    o.drive.abort();
                }
                quinn::Endpoint::new(
                    nbtls_quinn::endpoint_config(),
                    None,
                    UdpSocket::bind("0.0.0.0:0").unwrap(),
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(|e| e.to_string())?
            }
        };
        let cfg = nbtls_quinn::client_config(self.tls.clone()).map_err(|e| e.to_string())?;
        let t = Instant::now();
        let qc = tokio::time::timeout(
            Duration::from_secs(10),
            ep.connect_with(cfg, self.addr, &self.host)
                .map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|_| "handshake timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(qc.clone()))
            .await
            .map_err(|e| e.to_string())?;
        let drive = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        println!(
            "  connected in {} ms (local port {})",
            t.elapsed().as_millis(),
            ep.local_addr().map(|a| a.port()).unwrap_or(0)
        );
        self.conn = Some(Conn {
            ep,
            qc,
            send,
            drive,
        });
        Ok(())
    }

    fn sender(&self) -> Sender {
        self.conn.as_ref().unwrap().send.clone()
    }

    /// Reconnect if the connection has gone away (idle timeout, close).
    async fn ensure(&mut self) -> Result<(), String> {
        if self
            .conn
            .as_ref()
            .is_some_and(|c| c.qc.close_reason().is_some())
        {
            println!(
                "  connection closed: {}",
                self.conn.as_ref().unwrap().qc.close_reason().unwrap()
            );
            self.reconnects += 1;
            self.connect().await?;
        }
        Ok(())
    }

    /// GET with one reconnect if the connection has gone away.
    async fn get(&mut self, path: &str) -> Result<(Bytes, u128), String> {
        self.ensure().await?;
        match fetch(self.sender(), &self.host, path, None).await {
            Ok(r) => Ok(r),
            Err(e) => {
                println!("  request failed ({e}); reconnecting");
                self.reconnects += 1;
                self.connect().await?;
                fetch(self.sender(), &self.host, path, None).await
            }
        }
    }
}

/// GET `path`; with `abandon`, give up after that long (STOP_SENDING).
async fn fetch(
    mut send: Sender,
    host: &str,
    path: &str,
    abandon: Option<Duration>,
) -> Result<(Bytes, u128), String> {
    let t = Instant::now();
    let req = http::Request::get(format!("https://{host}{path}"))
        .body(())
        .unwrap();
    let mut s = send.send_request(req).await.map_err(|e| e.to_string())?;
    s.finish().await.map_err(|e| e.to_string())?;
    let body = async {
        let resp = s.recv_response().await.map_err(|e| e.to_string())?;
        if resp.status() != 200 {
            return Err(format!("status {}", resp.status()));
        }
        let mut out = Vec::new();
        while let Some(mut b) = s.recv_data().await.map_err(|e| e.to_string())? {
            out.extend_from_slice(&b.copy_to_bytes(b.remaining()));
        }
        Ok(Bytes::from(out))
    };
    match abandon {
        None => body.await.map(|b| (b, t.elapsed().as_millis())),
        Some(d) => match tokio::time::timeout(d, body).await {
            Ok(r) => r.map(|b| (b, t.elapsed().as_millis())),
            Err(_) => Err("abandoned".into()), // dropping the stream sends STOP_SENDING
        },
    }
}

fn resolve(dir: &str, uri: &str) -> String {
    if uri.starts_with('/') {
        uri.to_string()
    } else {
        format!("{dir}{uri}")
    }
}

fn dir_of(path: &str) -> String {
    path.rsplit_once('/')
        .map(|(d, _)| format!("{d}/"))
        .unwrap_or_else(|| "/".into())
}

struct Media {
    init: Option<String>,
    segs: Vec<(f64, String)>,
}

fn parse_media(dir: &str, text: &str) -> Media {
    let mut m = Media {
        init: None,
        segs: Vec::new(),
    };
    let mut dur = 0.0;
    for l in text.lines() {
        if let Some(r) = l.strip_prefix("#EXT-X-MAP:URI=\"") {
            m.init = r.split('"').next().map(|u| resolve(dir, u));
        } else if let Some(r) = l.strip_prefix("#EXTINF:") {
            dur = r
                .split(',')
                .next()
                .and_then(|d| d.parse().ok())
                .unwrap_or(0.0);
        } else if !l.starts_with('#') && !l.trim().is_empty() {
            m.segs.push((dur, resolve(dir, l.trim())));
        }
    }
    m
}

#[tokio::main]
async fn main() {
    let mut a = std::env::args().skip(1);
    let url = a.next().expect("usage: h3_play MASTER_URL [--speed X] [--buffer SECS] [--switch-at K] [--pause-at K --pause SECS] [--same-port] [-t SECS]");
    let (mut speed, mut buffer, mut switch_at, mut pause_at, mut pause, mut same_port, mut secs) =
        (4.0f64, 12.0f64, None, None, 0u64, false, 300u64);
    let mut abandon = 10u64;
    while let Some(f) = a.next() {
        let mut v = || a.next().unwrap_or_else(|| panic!("{f} needs a value"));
        match f.as_str() {
            "--speed" => speed = v().parse().unwrap(),
            "--buffer" => buffer = v().parse().unwrap(),
            "--switch-at" => switch_at = Some(v().parse::<usize>().unwrap()),
            "--pause-at" => pause_at = Some(v().parse::<usize>().unwrap()),
            "--pause" => pause = v().parse().unwrap(),
            "--same-port" => same_port = true,
            "--abandon" => abandon = v().parse().unwrap(),
            "-t" => secs = v().parse().unwrap(),
            _ => panic!("unknown option {f}"),
        }
    }
    let rest = url.strip_prefix("https://").expect("https URL");
    let (host, master) = rest
        .split_once('/')
        .map(|(h, p)| (h.to_string(), format!("/{p}")))
        .unwrap();
    let addr = (host.as_str(), 443)
        .to_socket_addrs()
        .expect("resolve")
        .find(|a| a.is_ipv4())
        .expect("no IPv4 address");
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_default_verify_paths().unwrap();
    b.set_verify(SslVerifyMode::PEER);
    b.set_alpn_protos(b"\x02h3").unwrap();
    let mut c = Client {
        host,
        addr,
        tls: b.build(),
        same_port,
        conn: None,
        reconnects: 0,
    };

    let r = tokio::time::timeout(Duration::from_secs(secs), async move {
        let t0 = Instant::now();
        c.connect().await?;
        // ---- playlists ----
        let mdir = dir_of(&master);
        let (m, _) = c.get(&master).await?;
        let m = String::from_utf8_lossy(&m).into_owned();
        let mut variants: Vec<(u64, String)> = Vec::new();
        let mut audio = None;
        let mut bw = 0;
        for l in m.lines() {
            if let Some(r) = l.strip_prefix("#EXT-X-STREAM-INF:") {
                bw = r.split(',').find_map(|kv| kv.strip_prefix("BANDWIDTH=")).and_then(|v| v.parse().ok()).unwrap_or(0);
            } else if l.starts_with("#EXT-X-MEDIA:TYPE=AUDIO") && l.contains("DEFAULT=YES") {
                audio = l.split("URI=\"").nth(1).and_then(|r| r.split('"').next()).map(|u| resolve(&mdir, u));
            } else if !l.starts_with('#') && !l.trim().is_empty() {
                variants.push((bw, resolve(&mdir, l.trim())));
            }
        }
        variants.sort();
        let (lo, hi) = (variants.first().ok_or("no variants")?.1.clone(), variants.last().unwrap().1.clone());
        let mut media = Vec::new();
        for p in [&hi, &lo] {
            let (t, _) = c.get(p).await?;
            media.push(parse_media(&dir_of(p), &String::from_utf8_lossy(&t)));
        }
        let (hi_m, lo_m) = (&media[0], &media[1]);
        let au = match &audio {
            Some(p) => {
                let (t, _) = c.get(p).await?;
                Some(parse_media(&dir_of(p), &String::from_utf8_lossy(&t)))
            }
            None => None,
        };
        for init in [hi_m.init.clone(), lo_m.init.clone(), au.as_ref().and_then(|a| a.init.clone())].into_iter().flatten() {
            c.get(&init).await?;
        }
        println!("playlists: {} video segments, audio {}, variants {} (best {} bit/s)", hi_m.segs.len(), au.is_some(), variants.len(), variants.last().unwrap().0);

        // ---- playback ----
        let (mut buffered, mut played, mut stall, mut bytes) = (0.0f64, 0.0f64, 0.0f64, 0u64);
        let mut started: Option<Instant> = None;
        let mut startup = 0u128;
        let mut clock = Instant::now();
        let mut use_lo = false;
        for k in 0..hi_m.segs.len() {
            // move the playhead
            let advance = |played: &mut f64, stall: &mut f64, buffered: f64, clock: &mut Instant, started: bool| {
                let dt = clock.elapsed().as_secs_f64() * speed;
                *clock = Instant::now();
                if !started {
                    return;
                }
                let can = (buffered - *played).max(0.0);
                if dt > can {
                    *stall += (dt - can) / speed;
                    *played = buffered;
                } else {
                    *played += dt;
                }
            };
            if pause_at == Some(k) {
                println!("  pause {pause} s");
                tokio::time::sleep(Duration::from_secs(pause)).await;
                clock = Instant::now(); // paused: the playhead stood still
            }
            loop {
                advance(&mut played, &mut stall, buffered, &mut clock, started.is_some());
                if buffered - played < buffer {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if switch_at == Some(k) {
                c.ensure().await?;
                match fetch(c.sender(), &c.host, &hi_m.segs[k].1, Some(Duration::from_millis(abandon))).await {
                    Err(e) => println!("  seg {k} best variant {e} after {abandon} ms -> lowest"),
                    Ok(_) => println!("  seg {k} best variant came within {abandon} ms anyway"),
                }
                use_lo = true;
            }
            if switch_at.is_some_and(|s| k == s + 3) {
                use_lo = false;
            }
            let (dur, vpath) = if use_lo { lo_m.segs[k].clone() } else { hi_m.segs[k].clone() };
            let apath = au.as_ref().and_then(|a| a.segs.get(k)).map(|s| s.1.clone());
            // video and audio segments in parallel, as players do
            c.ensure().await?;
            let vs = c.sender();
            let host = c.host.clone();
            let aud = apath.map(|p| tokio::spawn(async move { fetch(vs, &host, &p, None).await }));
            let (v, vms) = c.get(&vpath).await?;
            let a_len = match aud {
                Some(h) => h.await.map_err(|e| e.to_string())??.0.len(),
                None => 0,
            };
            bytes += (v.len() + a_len) as u64;
            advance(&mut played, &mut stall, buffered, &mut clock, started.is_some());
            buffered += dur;
            if started.is_none() {
                started = Some(Instant::now());
                startup = t0.elapsed().as_millis();
            }
            println!(
                "seg {k:>3} {} {:>8} B video + {:>6} B audio in {vms:>5} ms, buffer {:>5.1} s",
                if use_lo { "lo" } else { "HI" },
                v.len(),
                a_len,
                buffered - played
            );
        }
        // play out the rest
        let left = (buffered - played) / speed;
        tokio::time::sleep(Duration::from_secs_f64(left)).await;
        println!(
            "summary segments={} bytes={} startup={startup}ms stalls={:.2}s reconnects={} wall={}ms",
            hi_m.segs.len(),
            bytes,
            stall,
            c.reconnects,
            t0.elapsed().as_millis()
        );
        Ok::<(), String>(())
    })
    .await;
    match r {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            println!("fail: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            println!("fail: not done in {secs} s");
            std::process::exit(1);
        }
    }
}
