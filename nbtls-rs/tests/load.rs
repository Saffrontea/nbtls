// SPDX-License-Identifier: MIT
//! Load and throughput of the binding (nbtls on both ends, tokio). Not run by
//! default; one at a time:
//!   cargo test --release --test load -- --ignored --nocapture --test-threads 1
//! Knobs: NBTLS_LOAD_CONNS (concurrent connections), NBTLS_LOAD_BYTES (bulk),
//! NBTLS_LOAD_CHURN (sequential connections), NBTLS_LOAD_ECHO_PAR (echoes in
//! flight). Every test checks its plan against the host's mbuf limits first and
//! exits if the kernel's mbuf zones pass half full (tests/guard).
#![cfg(target_os = "freebsd")] // the guard reads FreeBSD's mbuf zones
mod guard;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslVerifyMode, SslVersion,
};
use openssl::x509::{X509Builder, X509NameBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use nbtls::{Ktls, TlsStream};

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// NBTLS_LOAD_RELEASE=1: SSL_MODE_RELEASE_BUFFERS (OpenSSL frees its record
/// buffers while idle), to measure what they cost per idle connection.
fn modes(c: &mut SslContextBuilder) {
    if env("NBTLS_LOAD_RELEASE", 0) == 1 {
        c.set_mode(SslMode::RELEASE_BUFFERS);
    }
}

fn server_ctx() -> SslContext {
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
    let mut c = SslContext::builder(SslMethod::tls_server()).unwrap();
    c.set_private_key(&key).unwrap();
    c.set_certificate(&b.build()).unwrap();
    modes(&mut c);
    c.build()
}

fn client_ctx(max: Option<SslVersion>) -> SslContext {
    let mut c = SslContext::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    c.set_max_proto_version(max).unwrap();
    modes(&mut c);
    c.build()
}

fn raise_nofile() {
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut r);
        r.rlim_cur = r.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &r);
    }
}

fn rss_kib() -> i64 {
    // current resident size (getrusage's ru_maxrss only ever grows)
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

fn open_fds() -> usize {
    ["/dev/fd", "/proc/self/fd"]
        .iter()
        .find_map(|d| std::fs::read_dir(d).ok())
        .map(|r| r.count())
        .unwrap_or(0)
}

async fn listener() -> TcpListener {
    let s = TcpSocket::new_v4().unwrap();
    s.set_reuseaddr(true).unwrap();
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    s.listen(8192).unwrap()
}

fn pct(v: &mut [Duration], p: f64) -> Duration {
    v.sort();
    v[((v.len() as f64 - 1.0) * p) as usize]
}

/// Echo server: accept with nbtls, echo until EOF, shut down.
fn serve(l: TcpListener, sc: SslContext, ktls: Ktls, errors: Arc<AtomicUsize>) {
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let sc = sc.clone();
            let errors = errors.clone();
            tokio::spawn(async move {
                let r: Result<(), Box<dyn std::error::Error>> = async {
                    let mut t = TlsStream::accept(Ssl::new(&sc)?, tcp, ktls).await?;
                    let mut buf = vec![0u8; 16 * 1024]; // one record; idle conns hold it
                    loop {
                        let n = t.read(&mut buf).await?;
                        SRV_IN.fetch_add(n, Ordering::Relaxed);
                        if n == 0 {
                            break;
                        }
                        t.write_all(&buf[..n]).await?;
                        t.flush().await?; // or the last record may wait in O3's pending bytes
                        SRV_OUT.fetch_add(n, Ordering::Relaxed);
                    }
                    t.shutdown().await?;
                    Ok(())
                }
                .await;
                if let Err(e) = r {
                    eprintln!("server: {e}");
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
}

/// Admission for the concurrent test: at most `permits` handshakes in flight
/// (the listen queue is capped by kern.ipc.soacceptqueue, 128 by default), then
/// all connections wait for each other, so all of them are live at once.
struct Gate {
    handshakes: tokio::sync::Semaphore,
    all_up: tokio::sync::Barrier,
    /// Echoes in flight: each holds about 4× its size in socket buffers
    /// (both directions, sender and receiver side, over loopback).
    echoes: tokio::sync::Semaphore,
    /// RSS when every connection is up, before any echo (taken by the leader).
    rss_up: AtomicUsize,
    /// How many connections have passed each stage (see STAGES): when the
    /// test stops making progress it says where the connections are.
    passed: [AtomicUsize; STAGES.len()],
    conns: Vec<Progress>,
    next: AtomicUsize,
}

/// Bytes the echo server has read and written back (all connections).
static SRV_IN: AtomicUsize = AtomicUsize::new(0);
static SRV_OUT: AtomicUsize = AtomicUsize::new(0);

/// Per-connection echo progress (client side): bytes written, bytes read back.
#[derive(Default)]
struct Progress {
    wr: AtomicUsize,
    rd: AtomicUsize,
}

const STAGES: [&str; 11] = [
    "permit",
    "tcp",
    "tls",
    "up 1",
    "up 2",
    "echo permit",
    "echoed",
    "closed",
    "close_notify",
    "joined (main)",
    "slept (main)",
];

impl Gate {
    fn pass(&self, stage: usize) {
        self.passed[stage].fetch_add(1, Ordering::Relaxed);
    }
    fn stuck(&self, size: usize) -> String {
        let mut v: Vec<String> = self
            .conns
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.wr.load(Ordering::Relaxed) > 0 && p.rd.load(Ordering::Relaxed) < size
            })
            .map(|(i, p)| {
                format!(
                    "#{i} wrote {} read {}",
                    p.wr.load(Ordering::Relaxed),
                    p.rd.load(Ordering::Relaxed)
                )
            })
            .collect();
        v.truncate(20);
        format!(
            "{}; server in {} out {}",
            v.join(", "),
            SRV_IN.load(Ordering::Relaxed),
            SRV_OUT.load(Ordering::Relaxed)
        )
    }
    fn report(&self) -> String {
        STAGES
            .iter()
            .zip(&self.passed)
            .map(|(n, c)| format!("{n} {}", c.load(Ordering::Relaxed)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

async fn client_echo(
    port: u16,
    cc: SslContext,
    ktls: Ktls,
    size: usize,
) -> Result<(Duration, Duration), Box<dyn std::error::Error + Send + Sync>> {
    client_echo_gated(port, cc, ktls, size, None).await
}

async fn client_echo_gated(
    port: u16,
    cc: SslContext,
    ktls: Ktls,
    size: usize,
    gate: Option<Arc<Gate>>,
) -> Result<(Duration, Duration), Box<dyn std::error::Error + Send + Sync>> {
    let permit = match &gate {
        Some(g) => Some(g.handshakes.acquire().await?),
        None => None,
    };
    let pass = |i: usize| {
        if let Some(g) = &gate {
            g.pass(i)
        }
    };
    pass(0);
    let t0 = Instant::now();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await;
    let t = match tcp {
        Ok(tcp) => {
            pass(1);
            TlsStream::connect(Ssl::new(&cc)?, tcp, ktls)
                .await
                .map_err(|e| e.into())
        }
        Err(e) => Err::<TlsStream<TcpStream>, Box<dyn std::error::Error + Send + Sync>>(e.into()),
    };
    let hs = t0.elapsed();
    if t.is_ok() {
        pass(2);
    }
    drop(permit);
    if let Some(g) = &gate {
        let leader = g.all_up.wait().await.is_leader();
        g.pass(3);
        if leader {
            // also on failure, or the others wait forever
            g.rss_up.store(rss_kib() as usize, Ordering::Relaxed);
        }
        g.all_up.wait().await; // nobody echoes before the sample
        g.pass(4);
    }
    let mut t = t?;
    let _echo = match &gate {
        Some(g) => Some(g.echoes.acquire().await?),
        None => None,
    };
    pass(5);
    let t0 = Instant::now();
    let data: Vec<u8> = (0..size as u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let (mut r, mut w) = tokio::io::split(t);
    let d2 = data.clone();
    let me = gate
        .as_ref()
        .map(|g| (g.clone(), g.next.fetch_add(1, Ordering::Relaxed)));
    let me2 = me.clone();
    let writer = tokio::spawn(async move {
        let mut off = 0;
        while off < d2.len() {
            let n = w.write(&d2[off..]).await?;
            off += n;
            if let Some((g, i)) = &me2 {
                g.conns[*i].wr.store(off, Ordering::Relaxed);
            }
        }
        w.flush().await?;
        Ok::<_, std::io::Error>(w)
    });
    let mut back = vec![0u8; size];
    let mut got = 0;
    while got < size {
        let n = r.read(&mut back[got..]).await?;
        if n == 0 {
            return Err("eof during echo".into());
        }
        got += n;
        if let Some((g, i)) = &me {
            g.conns[*i].rd.store(got, Ordering::Relaxed);
        }
    }
    let w = writer.await??;
    if back != data {
        return Err("echo differs".into());
    }
    pass(6);
    t = r.unsplit(w);
    t.shutdown().await?;
    pass(7);
    let mut rest = [0u8; 1];
    let n = t.read(&mut rest).await?; // server's close_notify
    pass(8);
    if n != 0 {
        return Err("data after echo".into());
    }
    Ok((hs, t0.elapsed()))
}

/// N connections live at once: handshakes admitted 100 at a time; once all are
/// up, they echo `size` bytes, ECHO_PAR at a time, and exchange close_notify.
/// The second latency is one echo+close, from its admission to its end.
#[test]
#[ignore]
fn load_concurrent_echo() {
    raise_nofile();
    let conns = env("NBTLS_LOAD_CONNS", 2000);
    let size = env("NBTLS_LOAD_ECHO", 64 * 1024);
    let echo_par = env("NBTLS_LOAD_ECHO_PAR", 64);
    // idle established connections hold no data; handshakes ~16 KiB each way
    guard::budget(
        "concurrent echo",
        (echo_par * size * 4 + 100 * 32 * 1024) as u64,
    );
    let _w = guard::watch();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let l = listener().await;
        let port = l.local_addr().unwrap().port();
        let errors = Arc::new(AtomicUsize::new(0));
        serve(l, server_ctx(), Ktls::Off, errors.clone());
        // NBTLS_LOAD_TLS12=1: no spill wbio (TLS 1.3 only, W1)
        let cc = client_ctx((env("NBTLS_LOAD_TLS12", 0) == 1).then_some(SslVersion::TLS1_2));
        let fds0 = open_fds();
        let rss0 = rss_kib();
        let t = Instant::now();
        let gate = Arc::new(Gate { handshakes: tokio::sync::Semaphore::new(100), all_up: tokio::sync::Barrier::new(conns), echoes: tokio::sync::Semaphore::new(echo_par), rss_up: AtomicUsize::new(0), passed: Default::default(), conns: (0..conns).map(|_| Progress::default()).collect(), next: AtomicUsize::new(0) });
        let tasks: Vec<_> = (0..conns).map(|_| tokio::spawn(client_echo_gated(port, cc.clone(), Ktls::Off, size, Some(gate.clone())))).collect();
        let (mut hs, mut total, mut failed) = (vec![], vec![], 0);
        // Watched from a plain thread, not from the runtime: if the runtime
        // stops making progress, the counters say where (and the process exits).
        let (g2, done) = (gate.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let d2 = done.clone();
        std::thread::spawn(move || {
            let mut last = String::new();
            let mut still = 0;
            while !d2.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                let now = g2.report();
                still = if now == last { still + 1 } else { 0 };
                if still == 10 {
                    eprintln!("STALL 5 s: {now}");
                    eprintln!("  stuck echoes: {}", g2.stuck(size));
                    // sockets still holding bytes: data in the kernel nobody reads?
                    let o = std::process::Command::new("netstat").args(["-an", "-p", "tcp"]).output().unwrap();
                    for l in String::from_utf8_lossy(&o.stdout).lines() {
                        let f: Vec<&str> = l.split_whitespace().collect();
                        if f.len() >= 6 && f[3].contains(&format!(".{port}")) || f.len() >= 6 && f[4].contains(&format!(".{port}")) {
                            eprintln!("  {l}");
                        }
                    }
                    std::process::exit(4);
                }
                last = now;
            }
        });
        for task in tasks {
            let res = task.await.unwrap();
            gate.pass(9);
            match res {
                Ok((h, a)) => {
                    hs.push(h);
                    total.push(a);
                }
                Err(e) => {
                    failed += 1;
                    if failed <= 5 {
                        eprintln!("client: {e}");
                    }
                }
            }
        }
        let el = t.elapsed();
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.pass(10);
        done.store(true, Ordering::Relaxed);
        println!(
            "{conns} concurrent, {size} B echo {echo_par} at a time: {el:?}, {:.0} conn/s, failed {failed} (server errors {})",
            conns as f64 / el.as_secs_f64(),
            errors.load(Ordering::Relaxed)
        );
        if !hs.is_empty() {
            println!(
                "  handshake p50 {:?} p99 {:?} max {:?}; echo+close p50 {:?} p99 {:?} max {:?}",
                pct(&mut hs, 0.5),
                pct(&mut hs, 0.99),
                pct(&mut hs, 1.0),
                pct(&mut total, 0.5),
                pct(&mut total, 0.99),
                pct(&mut total, 1.0)
            );
        }
        let up = gate.rss_up.load(Ordering::Relaxed) as i64 - rss0;
        println!("  RSS with all up (idle) +{up} KiB = {:.1} KiB/conn (both ends); after echo +{} KiB; open fds before {fds0}, after {}", up as f64 / conns as f64, rss_kib() - rss0, open_fds());
        assert_eq!(failed, 0);
        assert_eq!(errors.load(Ordering::Relaxed), 0);
    });
}

/// One connection, one direction, NBTLS_LOAD_BYTES bytes: plain TCP vs nbtls
/// TLS 1.3 (userland) vs TLS 1.2 with KTLS on one side (where the kernel has
/// it). Not on both sides: on one FreeBSD kernel KTLS RX rejects KTLS TX
/// records (L1, PR 296498).
#[test]
#[ignore]
fn load_bulk_throughput() {
    let bytes = env("NBTLS_LOAD_BYTES", 1 << 30);
    // one connection; both sockets may autotune up to tcp.{send,recv}buf_max
    let maxbuf = std::process::Command::new("sysctl")
        .args(["-n", "net.inet.tcp.sendbuf_max"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);
    guard::budget("bulk", 2 * maxbuf);
    let _w = guard::watch();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for (name, tls, max, ktls_c, ktls) in [
            ("plain TCP", false, None, Ktls::Off, Ktls::Off),
            ("TLS 1.3 userland", true, None, Ktls::Off, Ktls::Off),
            (
                "TLS 1.2 userland",
                true,
                Some(SslVersion::TLS1_2),
                Ktls::Off,
                Ktls::Off,
            ),
            (
                "TLS 1.2 KTLS sender",
                true,
                Some(SslVersion::TLS1_2),
                Ktls::Tls12,
                Ktls::Off,
            ),
            (
                "TLS 1.2 KTLS receiver",
                true,
                Some(SslVersion::TLS1_2),
                Ktls::Off,
                Ktls::Tls12,
            ),
        ] {
            let l = listener().await;
            let port = l.local_addr().unwrap().port();
            let sc = server_ctx();
            let recv = tokio::spawn(async move {
                let (tcp, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 256 * 1024];
                let mut got = 0usize;
                if tls {
                    let mut t = TlsStream::accept(Ssl::new(&sc).unwrap(), tcp, ktls)
                        .await
                        .unwrap();
                    let k = t.ktls();
                    loop {
                        let n = t.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    (got, k)
                } else {
                    let mut tcp = tcp;
                    loop {
                        let n = tcp.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    (got, "-")
                }
            });
            let chunk = vec![0x5au8; 256 * 1024];
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let t = Instant::now();
            let k_c;
            if tls {
                let mut s = TlsStream::connect(Ssl::new(&client_ctx(max)).unwrap(), tcp, ktls_c)
                    .await
                    .unwrap();
                k_c = s.ktls();
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(chunk.len());
                    s.write_all(&chunk[..n]).await.unwrap();
                    left -= n;
                }
                s.shutdown().await.unwrap();
            } else {
                k_c = "-";
                let mut tcp = tcp;
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(chunk.len());
                    tcp.write_all(&chunk[..n]).await.unwrap();
                    left -= n;
                }
                tcp.shutdown().await.unwrap();
            }
            let (got, ktls_s) = recv.await.unwrap();
            let el = t.elapsed();
            assert_eq!(got, bytes);
            println!(
                "{name:<24} {:>7.0} MB/s  (ktls client {k_c}, server {ktls_s})",
                bytes as f64 / el.as_secs_f64() / 1e6
            );
        }
    });
}

/// Many sequential short connections: nothing accumulates (fds, memory).
#[test]
#[ignore]
fn load_churn() {
    raise_nofile();
    let n = env("NBTLS_LOAD_CHURN", 20_000);
    let par = 32;
    guard::budget("churn", (par * 1024 * 4 + par * 32 * 1024) as u64);
    let _w = guard::watch();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let l = listener().await;
        let port = l.local_addr().unwrap().port();
        let errors = Arc::new(AtomicUsize::new(0));
        serve(l, server_ctx(), Ktls::Off, errors.clone());
        let cc = client_ctx(None);
        let run = |count: usize| {
            let cc = cc.clone();
            async move {
                let done = Arc::new(AtomicUsize::new(0));
                let workers: Vec<_> = (0..par)
                    .map(|_| {
                        let (cc, done) = (cc.clone(), done.clone());
                        tokio::spawn(async move {
                            while done.fetch_add(1, Ordering::Relaxed) < count {
                                client_echo(port, cc.clone(), Ktls::Off, 1024).await.expect("churn connection");
                            }
                        })
                    })
                    .collect();
                for w in workers {
                    w.await.unwrap();
                }
            }
        };
        run(2000).await; // warm-up: allocator arenas, TIME_WAIT steady state
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (fds0, rss0) = (open_fds(), rss_kib());
        let t = Instant::now();
        run(n).await;
        let el = t.elapsed();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (fds1, rss1) = (open_fds(), rss_kib());
        println!("{n} connections ({par} at a time): {el:?}, {:.0} conn/s; fds {fds0} → {fds1}; RSS +{} KiB", n as f64 / el.as_secs_f64(), rss1 - rss0);
        assert_eq!(errors.load(Ordering::Relaxed), 0);
        assert!(fds1 <= fds0 + 4, "fds leak");
        assert!(rss1 - rss0 < 16 * 1024, "memory grows with connections");
    });
}
