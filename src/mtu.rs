//! MTU test: finds the largest packet that crosses the path to a target
//! without being fragmented, and the TCP MSS that follows from it.
//!
//! Echo requests are sent with the IPv4 Don't Fragment flag, and the size is
//! found by binary search (about 11 sizes for a 1500-byte maximum). A size
//! is "too big" when the probe is refused — by the local interface, or by a
//! router answering "fragmentation needed" — or when every attempt gets no
//! reply (a path that silently drops big packets: a PMTUD black hole).
//! Several attempts per size keep an ordinary packet loss from being taken
//! for "too big".

use std::fs::File;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::app::Event;
use crate::ping::{Backend, EchoOptions, PingErr};
use crate::util;

/// IPv4 header (20) + ICMP echo header (8) around the payload.
pub const ICMP_OVERHEAD: u16 = 28;
/// IPv4 header (20) + TCP header (20) inside the MTU.
const TCP_OVERHEAD_V4: u16 = 40;
/// IPv6 header (40) + TCP header (20) inside the MTU.
const TCP_OVERHEAD_V6: u16 = 60;
/// First probe: small enough to cross any IPv4 path (576-byte minimum).
const BASELINE_PAYLOAD: u16 = 32;
/// Smallest and largest MTU the test accepts as its upper bound.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=9000;
/// Pause after each probe, so a target that rate-limits ICMP keeps answering.
const PAUSE: Duration = Duration::from_millis(150);

pub struct MtuParams {
    pub target: String,
    /// Largest MTU tried (1500 for Ethernet, more for jumbo frames).
    pub max_mtu: u16,
    /// Attempts per size before concluding "too big" on silence.
    pub attempts: u8,
    pub timeout: Duration,
    pub source: util::SourceConfig,
}

#[derive(Clone, Copy)]
pub enum ProbeOutcome {
    Reply(Duration),
    /// Refused as larger than the local interface or the path MTU.
    TooBig,
    Timeout,
}

pub struct MtuResult {
    pub ip: IpAddr,
    /// Largest ICMP payload that went through.
    pub payload: u16,
    /// payload + IPv4 and ICMP headers.
    pub mtu: u16,
    /// Even one byte above the maximum tested went through: the real MTU
    /// is larger than `mtu`.
    pub reached_max: bool,
    pub probes: u32,
}

impl MtuResult {
    pub fn mss_v4(&self) -> u16 {
        self.mtu - TCP_OVERHEAD_V4
    }

    pub fn mss_v6(&self) -> u16 {
        self.mtu.saturating_sub(TCP_OVERHEAD_V6)
    }
}

pub enum MtuEvent {
    Status(String),
    Probe {
        payload: u16,
        attempt: u8,
        outcome: ProbeOutcome,
    },
    Done(Result<MtuResult, String>),
}

pub struct MtuSession {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    pub log_file: PathBuf,
}

impl MtuSession {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }
}

/// Starts the search in a background thread; every probe goes to a CSV log
/// in logs/mtu/ and to the UI.
pub fn start(params: MtuParams, log_dir: &str, tx: Sender<Event>) -> Result<MtuSession, String> {
    let target = params.target.trim().to_string();
    if target.is_empty() {
        return Err("Enter a target (IPv4 or FQDN) beyond your internet exit.".to_string());
    }
    if !MTU_RANGE.contains(&params.max_mtu) {
        return Err(format!(
            "The maximum MTU must be between {} and {}.",
            MTU_RANGE.start(),
            MTU_RANGE.end()
        ));
    }
    let dir = util::ensure_log_dir(log_dir, "mtu")
        .map_err(|e| format!("failed to create log directory: {e}"))?;
    let path = dir.join(format!(
        "mtu_{}_{}.csv",
        util::now_file_str(),
        util::sanitize_filename(&target)
    ));
    let mut file = File::create(&path)
        .map_err(|e| format!("failed to create log file {}: {e}", path.display()))?;
    let _ = writeln!(
        file,
        "timestamp;target;ip;payload;packet_size;attempt;result;rtt_ms"
    );

    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let stop = stop.clone();
        let params = MtuParams { target, ..params };
        std::thread::spawn(move || {
            let mut search = Search {
                params: &params,
                backend: Backend::new(params.source.clone()),
                ip: None,
                file,
                stop: &stop,
                tx: &tx,
                probes: 0,
                seq: 0,
            };
            let result = search.run();
            search.log_result(&result);
            let _ = tx.send(Event::Mtu(MtuEvent::Done(result)));
        })
    };
    Ok(MtuSession {
        stop,
        handle,
        log_file: path,
    })
}

struct Search<'a> {
    params: &'a MtuParams,
    backend: Backend,
    ip: Option<IpAddr>,
    file: File,
    stop: &'a AtomicBool,
    tx: &'a Sender<Event>,
    probes: u32,
    seq: u16,
}

impl Search<'_> {
    fn status(&self, message: String) {
        let _ = self.tx.send(Event::Mtu(MtuEvent::Status(message)));
    }

    fn run(&mut self) -> Result<MtuResult, String> {
        let ip = util::resolve_host(&self.params.target)?;
        if !ip.is_ipv4() {
            return Err(format!(
                "{} resolves to {ip}: the MTU test needs an IPv4 target (Don't Fragment \
                 is an IPv4 flag).",
                self.params.target
            ));
        }
        self.ip = Some(ip);

        self.status(format!("checking that {ip} answers a small ping…"));
        if !self.fits(BASELINE_PAYLOAD)? {
            return Err(format!(
                "{ip} does not answer a small ping: choose a target that answers ping \
                 (e.g. 1.1.1.1 or 8.8.8.8)."
            ));
        }

        let max_payload = self.params.max_mtu - ICMP_OVERHEAD;
        self.status(format!(
            "trying the maximum, {} bytes…",
            self.params.max_mtu
        ));
        let (payload, reached_max) = if self.fits(max_payload)? {
            // One byte more tells "exactly the maximum" (the usual 1500 of
            // an Ethernet link) from "at least the maximum" (jumbo frames).
            self.status(format!(
                "trying one byte more, {} bytes…",
                self.params.max_mtu + 1
            ));
            let above = self.fits(max_payload + 1)?;
            (max_payload, above)
        } else {
            let payload = largest_fitting(BASELINE_PAYLOAD, max_payload - 1, |payload| {
                self.status(format!("trying {} bytes…", payload + ICMP_OVERHEAD));
                self.fits(payload)
            })?;
            (payload, false)
        };
        Ok(MtuResult {
            ip,
            payload,
            mtu: payload + ICMP_OVERHEAD,
            reached_max,
            probes: self.probes,
        })
    }

    /// Whether a `payload`-byte echo crosses the path unfragmented: the
    /// first reply says yes, a "too big" refusal says no, and so does
    /// silence on every attempt.
    fn fits(&mut self, payload: u16) -> Result<bool, String> {
        let ip = self.ip.expect("resolved before probing");
        self.backend.set_echo(EchoOptions {
            size: payload,
            dont_fragment: true,
        });
        for attempt in 1..=self.params.attempts.max(1) {
            if self.stop.load(Ordering::SeqCst) {
                return Err("stopped".to_string());
            }
            self.seq = self.seq.wrapping_add(1);
            let outcome = match self.backend.ping(ip, self.params.timeout, self.seq) {
                Ok(rtt) => ProbeOutcome::Reply(rtt),
                Err(PingErr::TooBig) => ProbeOutcome::TooBig,
                Err(PingErr::Timeout) => ProbeOutcome::Timeout,
                Err(PingErr::Other(e)) => return Err(e),
            };
            self.probes += 1;
            self.log_probe(payload, attempt, outcome);
            let _ = self.tx.send(Event::Mtu(MtuEvent::Probe {
                payload,
                attempt,
                outcome,
            }));
            std::thread::sleep(PAUSE);
            match outcome {
                ProbeOutcome::Reply(_) => return Ok(true),
                ProbeOutcome::TooBig => return Ok(false),
                ProbeOutcome::Timeout => {}
            }
        }
        Ok(false)
    }

    fn log_probe(&mut self, payload: u16, attempt: u8, outcome: ProbeOutcome) {
        let (result, rtt) = match outcome {
            ProbeOutcome::Reply(rtt) => ("OK", format!("{:.3}", rtt.as_secs_f64() * 1000.0)),
            ProbeOutcome::TooBig => ("TOO_BIG", String::new()),
            ProbeOutcome::Timeout => ("TIMEOUT", String::new()),
        };
        let _ = writeln!(
            self.file,
            "{};{};{};{payload};{};{attempt};{result};{rtt}",
            util::now_log_str(),
            self.params.target,
            self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            payload + ICMP_OVERHEAD,
        );
        let _ = self.file.flush();
    }

    fn log_result(&mut self, result: &Result<MtuResult, String>) {
        let line = match result {
            Ok(r) => format!(
                "# result: path MTU {}{} bytes, TCP MSS {} (IPv4) / {} (IPv6), \
                 largest payload {}, {} probes",
                if r.reached_max { ">= " } else { "" },
                r.mtu,
                r.mss_v4(),
                r.mss_v6(),
                r.payload,
                r.probes
            ),
            Err(e) => format!("# result: ERROR: {e}"),
        };
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
    }
}

/// Binary search: the largest value in `lo..=hi` for which `fits` holds,
/// given that `lo` fits and that nothing above the answer does.
fn largest_fitting<E>(
    mut lo: u16,
    mut hi: u16,
    mut fits: impl FnMut(u16) -> Result<bool, E>,
) -> Result<u16, E> {
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid)? {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

/// What a path MTU usually means.
pub fn mtu_hint(mtu: u16, reached_max: bool) -> String {
    let overhead = 1500_i32 - i32::from(mtu);
    match mtu {
        _ if reached_max && mtu >= 1500 => {
            "The whole tested size went through: no encapsulation reduces the MTU \
             (raise the maximum to test jumbo frames)."
                .to_string()
        }
        1500 => "Standard Ethernet MTU: no encapsulation on the path.".to_string(),
        1492 => "PPPoE (8-byte header): typical of fiber/DSL access over PPPoE.".to_string(),
        1480 => "IP-in-IP or 6in4 tunnel (20-byte header).".to_string(),
        1476 => "GRE tunnel (24-byte header).".to_string(),
        1420 => "WireGuard's default MTU.".to_string(),
        1400..=1499 => {
            format!("{overhead} bytes of encapsulation: VPN, IPsec, SD-WAN or another tunnel.")
        }
        _ if mtu > 1500 => "Jumbo frames on the path.".to_string(),
        _ => format!(
            "{overhead} bytes below Ethernet: heavy encapsulation (VPN over a tunnel) \
             or a misconfigured link."
        ),
    }
}

/// The equivalent system ping, to check the result by hand.
pub fn manual_check(ip: IpAddr, payload: u16) -> String {
    #[cfg(windows)]
    return format!("ping -f -l {payload} {ip}");
    #[cfg(target_os = "macos")]
    return format!("ping -D -s {payload} -c 3 {ip}");
    #[cfg(all(unix, not(target_os = "macos")))]
    return format!("ping -M do -s {payload} -c 3 {ip}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The search on a simulated path: sizes up to `path_mtu` fit.
    fn search(path_mtu: u16, max_mtu: u16) -> (u16, usize) {
        let mut probed = 0;
        let fits = |payload: u16| -> Result<bool, ()> {
            probed += 1;
            Ok(payload + ICMP_OVERHEAD <= path_mtu)
        };
        let payload = largest_fitting(BASELINE_PAYLOAD, max_mtu - ICMP_OVERHEAD, fits).unwrap();
        (payload + ICMP_OVERHEAD, probed)
    }

    #[test]
    fn binary_search_finds_the_path_mtu() {
        for path_mtu in [576, 1280, 1400, 1420, 1476, 1480, 1492, 1499, 1500] {
            let (mtu, probed) = search(path_mtu, 1500);
            assert_eq!(mtu, path_mtu);
            assert!(probed <= 11, "{probed} probes for {path_mtu}");
        }
        // Jumbo frames.
        assert_eq!(search(9000, 9000).0, 9000);
        assert_eq!(search(1500, 9000).0, 1500);
    }

    #[test]
    fn mss_follows_the_mtu() {
        let r = MtuResult {
            ip: "1.1.1.1".parse().unwrap(),
            payload: 1464,
            mtu: 1492,
            reached_max: false,
            probes: 12,
        };
        assert_eq!(r.mss_v4(), 1452);
        assert_eq!(r.mss_v6(), 1432);
    }

    #[test]
    fn hints_name_the_usual_encapsulations() {
        assert!(mtu_hint(1492, false).contains("PPPoE"));
        assert!(mtu_hint(1500, false).contains("Standard"));
        assert!(mtu_hint(1500, true).contains("whole tested size"));
        assert!(mtu_hint(1436, false).starts_with("64 bytes"));
    }

    /// Real search to a public address. Needs network access:
    /// `cargo test -- --ignored --nocapture live_mtu`.
    #[test]
    #[ignore = "needs network access"]
    fn live_mtu_search() {
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = std::env::temp_dir().join(format!("rt_live_mtu_{}", std::process::id()));
        for target in ["1.1.1.1", "8.8.8.8"] {
            let params = MtuParams {
                target: target.to_string(),
                // Above the usual 1500: exercises the search and "too big".
                max_mtu: 1600,
                attempts: 3,
                timeout: Duration::from_secs(1),
                source: Default::default(),
            };
            let session = start(params, dir.to_str().unwrap(), tx.clone()).unwrap();
            let result = loop {
                match rx
                    .recv_timeout(Duration::from_secs(60))
                    .expect("search timed out")
                {
                    Event::Mtu(MtuEvent::Done(result)) => break result,
                    Event::Mtu(MtuEvent::Probe {
                        payload, outcome, ..
                    }) => {
                        let outcome = match outcome {
                            ProbeOutcome::Reply(rtt) => format!("reply {rtt:?}"),
                            ProbeOutcome::TooBig => "too big".to_string(),
                            ProbeOutcome::Timeout => "timeout".to_string(),
                        };
                        eprintln!("  {target} {} bytes: {outcome}", payload + ICMP_OVERHEAD);
                    }
                    _ => {}
                }
            };
            while session.is_running() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let r = result.expect("MTU search");
            eprintln!(
                "{target}: MTU {} (MSS {}), {} probes — {}",
                r.mtu,
                r.mss_v4(),
                r.probes,
                mtu_hint(r.mtu, r.reached_max)
            );
            assert!(MTU_RANGE.contains(&r.mtu));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
