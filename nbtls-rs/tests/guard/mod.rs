// SPDX-License-Identifier: MIT
//! Host-protection for load tests. The test host is small (1 GB, ~122 MB of
//! mbuf clusters); when a kernel mbuf zone hits its limit the network stack
//! stops (ssh included) and the machine needs a reset. So: refuse plans that
//! cannot fit, and while running, exit the process (which frees every socket)
//! as soon as any zone passes half its limit or any allocation is denied.
//! Reads the UMA zone counters (sysctl vm.uma.*) every 2 ms; where they do not
//! exist (not FreeBSD) it does nothing.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The mbuf zones the kernel limits. When one reaches its limit, allocations
/// fail and the network stack stops.
const ZONES: [(&str, u64); 3] = [
    ("mbuf", 256),
    ("mbuf_cluster", 2048),
    ("mbuf_jumbo_page", 4096),
];

#[derive(Clone, Copy, Debug, Default)]
pub struct Mbuf {
    /// per zone: (items counted against the limit, limit). This includes the
    /// zone's cache: freed items stay counted until the cache is drained,
    /// which is what the limit is compared with (not `netstat -m` "current").
    pub zones: [(u64, u64); 3],
    /// allocations refused, all zones
    pub fails: u64,
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut v = 0u64;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: buffer of len bytes; the kernel writes at most len and reports what it wrote.
    let r = unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            (&mut v as *mut u64).cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    match (r, len) {
        (0, 8) => Some(v),
        (0, 4) => Some(v & 0xffff_ffff),
        _ => None,
    }
}

/// Microseconds per read (one sysctl per value), so it can be polled often.
pub fn read() -> Option<Mbuf> {
    let mut m = Mbuf::default();
    for (i, (z, _)) in ZONES.iter().enumerate() {
        m.zones[i] = (
            sysctl_u64(&format!("vm.uma.{z}.limit.items"))?,
            sysctl_u64(&format!("vm.uma.{z}.limit.max_items"))?,
        );
        m.fails += sysctl_u64(&format!("vm.uma.{z}.stats.fails"))?;
    }
    Some(m)
}

impl Mbuf {
    /// Bytes the cluster zones can hold in total.
    pub fn capacity(&self) -> u64 {
        self.zones[1].1 * ZONES[1].1 + self.zones[2].1 * ZONES[2].1
    }
    fn worst(&self) -> f64 {
        self.zones
            .iter()
            .map(|&(c, x)| c as f64 / x.max(1) as f64)
            .fold(0.0, f64::max)
    }
}

/// Refuse a plan whose estimated peak socket-buffer bytes exceed a quarter of
/// the cluster capacity.
pub fn budget(what: &str, peak_bytes: u64) {
    let Some(m) = read() else { return };
    let cap = m.capacity();
    println!(
        "  [guard] {what}: est. peak {} MiB of {} MiB mbuf clusters (limit 25%)",
        peak_bytes >> 20,
        cap >> 20
    );
    assert!(
        peak_bytes <= cap / 4,
        "[guard] {what}: plan does not fit this host; lower the knobs"
    );
}

pub struct Watch {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>, // worst zone use, permille
}

impl Watch {
    pub fn peak_permille(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        println!(
            "  [guard] peak mbuf zone use {:.1}% (of the kernel limit, cache included)",
            self.peak_permille() as f64 / 10.0
        );
    }
}

/// Poll every 2 ms; past 50% of any zone, or on a new refusal, print and
/// exit(3) at once.
pub fn watch() -> Option<Watch> {
    let m0 = read()?;
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let (s, p) = (stop.clone(), peak.clone());
    std::thread::spawn(move || {
        while !s.load(Ordering::Relaxed) {
            if let Some(m) = read() {
                let w = m.worst();
                p.fetch_max((w * 1000.0) as u64, Ordering::Relaxed);
                if w > 0.5 || m.fails > m0.fails {
                    eprintln!("[guard] ABORT: mbuf {m:?} (start {m0:?}); exiting to free sockets");
                    std::process::exit(3);
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    Some(Watch { stop, peak })
}
