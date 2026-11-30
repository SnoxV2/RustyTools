//! Speedtest core: the types shared by the test back ends (Cloudflare and
//! iperf3) and the UI, and the math that turns raw measurements into the
//! figures shown: latency median and jitter, and throughput that leaves out
//! the TCP ramp-up. `start` runs a test (latency, download, upload) in a
//! background thread and logs each finished test to a CSV file.

// Until the Speedtest page calls `start` and reads its events (next commit).
#![allow(dead_code)]

use std::fs::File;
use std::io::Write as _;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::app::Event;
use crate::util;

mod cloudflare;
mod iperf;

use iperf::IperfError;

pub const STREAMS: RangeInclusive<u8> = 1..=16;
/// Seconds per direction.
pub const DURATION_S: RangeInclusive<u64> = 5..=30;
/// How often the live graph gets a point.
const SAMPLE_EVERY: Duration = Duration::from_millis(250);
/// How often a phase checks whether its workers have ended.
const POLL: Duration = Duration::from_millis(20);
const CLOUDFLARE_PINGS: usize = 20;
const IPERF_CONNECTS: usize = 5;
/// The error of a part that `stop` cut short (never shown as a failure).
const STOPPED: &str = "Stopped.";
const ALL_BUSY: &str = "All Auto (FR) iperf3 servers are busy. Try again later or use Cloudflare.";

/// Where the throughput measurement runs.
pub enum Method {
    Cloudflare,
    /// `None` = Auto FR: pick a French iperf3 server.
    Iperf3 {
        server: Option<String>,
    },
}

pub struct SpeedParams {
    pub method: Method,
    pub streams: u8,
    pub duration: Duration,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Phase {
    Latency,
    Download,
    Upload,
}

#[derive(Clone, Copy)]
pub struct Latency {
    pub median: Duration,
    pub jitter: Duration,
}

pub struct SpeedResult {
    pub server: String,
    pub latency: Option<Latency>,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
}

pub enum SpeedEvent {
    Status(String),
    Server(String),
    /// `t` is seconds since the start of `phase`.
    Sample {
        phase: Phase,
        t: f64,
        bps: f64,
    },
    Done(Result<SpeedResult, String>),
}

/// Seconds of TCP ramp-up left out of a throughput measurement.
pub(crate) const RAMP_S: f64 = 1.0;

/// Median (lower middle value for an even count) and jitter (mean absolute
/// difference between consecutive samples, in arrival order).
pub(crate) fn latency_stats(samples: &[Duration]) -> Option<Latency> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort();
    let median = sorted[(sorted.len() - 1) / 2];

    let jitter = if samples.len() < 2 {
        Duration::ZERO
    } else {
        let total: Duration = samples
            .windows(2)
            .map(|w| w[0].max(w[1]) - w[0].min(w[1]))
            .sum();
        total / (samples.len() as u32 - 1)
    };
    Some(Latency { median, jitter })
}

/// Bits per second between the last point at or before `ramp_s` and the
/// final point. `points` are (seconds since phase start, total bytes so far).
pub(crate) fn trimmed_bps(points: &[(f64, u64)], ramp_s: f64) -> Option<f64> {
    if points.len() < 2 {
        return None;
    }
    let &(t0, b0) = points.iter().rev().find(|(t, _)| *t <= ramp_s)?;
    let &(t1, b1) = points.last()?;
    let elapsed = t1 - t0;
    if elapsed <= 0.0 {
        return None;
    }
    let bytes = b1.saturating_sub(b0) as f64;
    Some(bytes * 8.0 / elapsed)
}

pub struct SpeedSession {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    pub log_file: PathBuf,
}

impl SpeedSession {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }
}

/// Starts a test in a background thread: progress and result go to the UI,
/// the result also to a CSV log in logs/speedtest/.
pub fn start(
    params: SpeedParams,
    log_dir: &str,
    tx: Sender<Event>,
) -> Result<SpeedSession, String> {
    if !STREAMS.contains(&params.streams) {
        return Err(format!(
            "Parallel streams must be between {} and {}.",
            STREAMS.start(),
            STREAMS.end()
        ));
    }
    let secs = params.duration.as_secs_f64();
    if secs < *DURATION_S.start() as f64 || secs > *DURATION_S.end() as f64 {
        return Err(format!(
            "The duration must be between {} and {} seconds.",
            DURATION_S.start(),
            DURATION_S.end()
        ));
    }
    start_unchecked(params, log_dir, tx)
}

/// `start` without the checks, so the tests can run shorter tests.
fn start_unchecked(
    params: SpeedParams,
    log_dir: &str,
    tx: Sender<Event>,
) -> Result<SpeedSession, String> {
    let dir = util::ensure_log_dir(log_dir, "speedtest")
        .map_err(|e| format!("failed to create log directory: {e}"))?;
    let path = dir.join(format!("speedtest_{}.csv", util::now_file_str()));
    let mut file = File::create(&path)
        .map_err(|e| format!("failed to create log file {}: {e}", path.display()))?;
    let _ = writeln!(
        file,
        "timestamp;method;server;download_mbps;upload_mbps;latency_ms;jitter_ms"
    );

    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let result = match &params.method {
                Method::Cloudflare => cloudflare_test(&params, &stop, &tx),
                Method::Iperf3 { server } => iperf_test(server.as_deref(), &params, &stop, &tx),
            };
            if let Ok(r) = &result {
                log_result(&mut file, &params.method, r);
            }
            send(&tx, SpeedEvent::Done(result));
        })
    };
    Ok(SpeedSession {
        stop,
        handle,
        log_file: path,
    })
}

fn send(tx: &Sender<Event>, event: SpeedEvent) {
    let _ = tx.send(Event::Speed(event));
}

fn status(tx: &Sender<Event>, message: impl Into<String>) {
    send(tx, SpeedEvent::Status(message.into()));
}

fn stopped(stop: &AtomicBool) -> bool {
    stop.load(Ordering::SeqCst)
}

fn log_result(file: &mut File, method: &Method, r: &SpeedResult) {
    let method = match method {
        Method::Cloudflare => "cloudflare",
        Method::Iperf3 { .. } => "iperf3",
    };
    let mbps = |bps: Option<f64>| bps.map(|b| format!("{:.2}", b / 1e6)).unwrap_or_default();
    let ms = |d: Option<Duration>| {
        d.map(|d| format!("{:.3}", d.as_secs_f64() * 1000.0))
            .unwrap_or_default()
    };
    let _ = writeln!(
        file,
        "{};{method};{};{};{};{};{}",
        util::now_str(),
        r.server,
        mbps(r.download_bps),
        mbps(r.upload_bps),
        ms(r.latency.map(|l| l.median)),
        ms(r.latency.map(|l| l.jitter)),
    );
    let _ = file.flush();
}

/// The result from its three parts: an error only when none of them was
/// measured; otherwise `None` for each failed part, named in a status line.
fn finish(
    tx: &Sender<Event>,
    server: String,
    latency: Result<Latency, String>,
    download: Result<f64, String>,
    upload: Result<f64, String>,
) -> Result<SpeedResult, String> {
    if let (Err(e), Err(_), Err(_)) = (&latency, &download, &upload) {
        return Err(e.clone());
    }
    let failures = [
        ("Latency", latency.as_ref().err()),
        ("Download", download.as_ref().err()),
        ("Upload", upload.as_ref().err()),
    ];
    for (part, e) in failures {
        if let Some(e) = e.filter(|e| *e != STOPPED) {
            status(tx, format!("{part} failed: {e}"));
        }
    }
    Ok(SpeedResult {
        server,
        latency: latency.ok(),
        download_bps: download.ok(),
        upload_bps: upload.ok(),
    })
}

/// One throughput phase: `workers` threads run `work(deadline, counter)` on
/// one shared byte counter, sampled every 250 ms for the live graph. Returns
/// the workers' results (a panicked worker is left out) and the (seconds,
/// total bytes) points up to `duration`, for `trimmed_bps`.
fn run_phase<T: Send>(
    phase: Phase,
    workers: usize,
    duration: Duration,
    tx: &Sender<Event>,
    work: impl Fn(Instant, &AtomicU64) -> T + Sync,
) -> (Vec<T>, Vec<(f64, u64)>) {
    let counter = AtomicU64::new(0);
    let start = Instant::now();
    let deadline = start + duration;
    let mut points = vec![(0.0, 0)];
    let results = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| s.spawn(|| work(deadline, &counter)))
            .collect();
        let mut next = start + SAMPLE_EVERY;
        // Stops at the first point at or past the deadline: an iperf3 test
        // still exchanges results after it, with no data moving.
        let mut sampling = true;
        while !handles.iter().all(|h| h.is_finished()) {
            std::thread::sleep(POLL);
            if !sampling || Instant::now() < next {
                continue;
            }
            next += SAMPLE_EVERY;
            let t = start.elapsed().as_secs_f64();
            let total = counter.load(Ordering::Relaxed);
            let (t0, b0) = points[points.len() - 1];
            points.push((t, total));
            // Nothing to draw before the first bytes (e.g. a busy server).
            if total > 0 {
                let bps = total.saturating_sub(b0) as f64 * 8.0 / (t - t0);
                send(tx, SpeedEvent::Sample { phase, t, bps });
            }
            sampling = t < duration.as_secs_f64();
        }
        if sampling {
            // The workers ended before the next point: count their last bytes.
            points.push((
                start.elapsed().as_secs_f64(),
                counter.load(Ordering::Relaxed),
            ));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    (results, points)
}

fn cloudflare_test(
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> Result<SpeedResult, String> {
    send(tx, SpeedEvent::Server(cloudflare::SERVER.to_string()));
    let agent = cloudflare::agent();

    status(tx, "Latency…");
    let latency = cloudflare::latency_samples(&agent, CLOUDFLARE_PINGS, stop)
        .and_then(|s| latency_stats(&s).ok_or_else(|| "no reply".to_string()));
    let latency = if stopped(stop) {
        Err(STOPPED.to_string())
    } else {
        latency
    };

    type Work<'a> = &'a (dyn Fn(Instant, &AtomicU64) -> Result<(), String> + Sync);
    let throughput = |phase: Phase, label: &str, work: Work| -> Result<f64, String> {
        if stopped(stop) {
            return Err(STOPPED.to_string());
        }
        status(tx, label);
        let (results, points) = run_phase(phase, p.streams.into(), p.duration, tx, work);
        if stopped(stop) {
            return Err(STOPPED.to_string());
        }
        if !results.iter().any(Result::is_ok) {
            let first = results.into_iter().find_map(Result::err);
            return Err(first.unwrap_or_else(|| "every stream failed".to_string()));
        }
        trimmed_bps(&points, RAMP_S).ok_or_else(|| "too short to measure".to_string())
    };
    let download = throughput(Phase::Download, "Download…", &|deadline, counter| {
        cloudflare::download(&agent, deadline, stop, counter)
    });
    let upload = throughput(Phase::Upload, "Upload…", &|deadline, counter| {
        cloudflare::upload(&agent, deadline, stop, counter)
    });
    finish(
        tx,
        cloudflare::SERVER.to_string(),
        latency,
        download,
        upload,
    )
}

/// Median and jitter of TCP connects to `addr`; one failed connect (5 s)
/// is enough to give up on an unreachable server.
fn connect_latency(addr: SocketAddr) -> Option<Latency> {
    let mut times = iperf::connect_times(addr, 1);
    if times.is_empty() {
        return None;
    }
    times.extend(iperf::connect_times(addr, IPERF_CONNECTS - 1));
    latency_stats(&times)
}

/// One iperf3 run in the live graph's `phase`. `run_test`'s partial count
/// after a stop is dropped.
fn iperf_run(
    phase: Phase,
    addr: SocketAddr,
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> (Result<u64, IperfError>, Vec<(f64, u64)>) {
    let reverse = phase == Phase::Download;
    let (mut results, points) = run_phase(phase, 1, p.duration, tx, |_, counter| {
        iperf::run_test(addr, reverse, p.streams, p.duration, stop, counter)
    });
    let result = results
        .pop()
        .unwrap_or_else(|| Err(IperfError::Failed("test thread panicked".to_string())));
    (result, points)
}

fn iperf_error(host: &str, port: u16, e: IperfError) -> String {
    match e {
        IperfError::Busy => format!("{host}:{port} is busy"),
        IperfError::Failed(e) => format!("{host}:{port}: {e}"),
    }
}

/// Auto (FR) tries every candidate until one takes the download, and moves
/// on whether a server is busy or fails (a busy server may just reset the
/// connection). A custom server stops at its first error.
fn iperf_test(
    custom: Option<&str>,
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> Result<SpeedResult, String> {
    let auto = custom.is_none();
    let candidates = iperf::candidates(custom)?;
    let stopped_err = || Err(STOPPED.to_string());

    // Latency then download, on the first candidate that takes the test.
    let mut last_error = String::new();
    let mut chosen = None;
    for (host, port) in &candidates {
        if stopped(stop) {
            break;
        }
        let ip = match util::resolve_host(host) {
            Ok(ip) => ip,
            Err(e) if auto => {
                last_error = format!("{host}: {e}");
                continue;
            }
            Err(e) => return Err(format!("{host}: {e}")),
        };
        let addr = SocketAddr::new(ip, *port);
        status(tx, format!("Latency to {host}:{port}…"));
        let Some(latency) = connect_latency(addr) else {
            last_error = format!("cannot connect to {host}:{port}");
            if auto {
                continue;
            }
            return Err(last_error);
        };
        status(tx, format!("Download from {host}:{port}…"));
        let (result, points) = iperf_run(Phase::Download, addr, p, stop, tx);
        let download = match result {
            _ if stopped(stop) => stopped_err(),
            Ok(_) => trimmed_bps(&points, RAMP_S).ok_or_else(|| "too short to measure".to_string()),
            Err(e) => {
                last_error = iperf_error(host, *port, e);
                if auto {
                    continue;
                }
                Err(last_error.clone())
            }
        };
        chosen = Some((host, ip, *port, latency, download));
        break;
    }
    let Some((host, ip, port, latency, download)) = chosen else {
        if stopped(stop) {
            return Err(STOPPED.to_string());
        }
        status(tx, format!("Last error: {last_error}"));
        return Err(ALL_BUSY.to_string());
    };
    let server = format!("{host}:{port}");
    send(tx, SpeedEvent::Server(server.clone()));

    // Upload on the same server; Auto falls back to the host's other ports.
    let ports = std::iter::once(port).chain(
        candidates
            .iter()
            .filter(|(h, p)| h == host && *p != port)
            .map(|(_, p)| *p),
    );
    let mut upload = stopped_err();
    for port in ports {
        if stopped(stop) {
            upload = stopped_err();
            break;
        }
        status(tx, format!("Upload to {host}:{port}…"));
        let (result, _) = iperf_run(Phase::Upload, SocketAddr::new(ip, port), p, stop, tx);
        upload = match result {
            _ if stopped(stop) => stopped_err(),
            // The server's count over the test time (no ramp-up trim).
            Ok(bytes) => Ok(bytes as f64 * 8.0 / p.duration.as_secs_f64()),
            Err(e) => Err(iperf_error(host, port, e)),
        };
        if upload.is_ok() || stopped(stop) || !auto {
            break;
        }
    }
    finish(tx, server, Ok(latency), download, upload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{self, Receiver};

    #[test]
    fn latency_is_the_median_and_jitter_the_mean_step() {
        let ms = Duration::from_millis;
        let l = latency_stats(&[ms(10), ms(14), ms(12), ms(30), ms(11)]).unwrap();
        assert_eq!(l.median, ms(12));
        // |14-10| + |12-14| + |30-12| + |11-30| = 4 + 2 + 18 + 19 = 43, over 4
        assert_eq!(l.jitter, Duration::from_micros(10_750));
        assert!(latency_stats(&[]).is_none());
    }

    #[test]
    fn throughput_ignores_the_ramp_up_second() {
        // 0.5 MB in the first second, then 12.5 MB/s (100 Mbit/s) for 4 s.
        let pts = [
            (0.0, 0),
            (1.0, 500_000),
            (3.0, 25_500_000),
            (5.0, 50_500_000),
        ];
        assert_eq!(trimmed_bps(&pts, RAMP_S), Some(100_000_000.0));
        assert_eq!(trimmed_bps(&[(0.0, 0)], RAMP_S), None);
    }

    fn params(method: Method, streams: u8, secs: u64) -> SpeedParams {
        SpeedParams {
            method,
            streams,
            duration: Duration::from_secs(secs),
        }
    }

    fn custom(addr: SocketAddr) -> Method {
        Method::Iperf3 {
            server: Some(addr.to_string()),
        }
    }

    fn log_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rt_speed_{name}_{}", std::process::id()))
    }

    /// The test's result, printing its progress (seen with --nocapture).
    fn wait_done(rx: &Receiver<Event>, limit: Duration) -> Result<SpeedResult, String> {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left).expect("no result in time") {
                Event::Speed(SpeedEvent::Done(r)) => return r,
                Event::Speed(SpeedEvent::Status(s)) => println!("{s}"),
                Event::Speed(SpeedEvent::Server(s)) => println!("server: {s}"),
                _ => {}
            }
        }
    }

    #[test]
    fn a_full_iperf_test_reports_both_directions() {
        let addr = iperf::fake_server::spawn(false, false);
        let dir = log_dir("full");
        let (tx, rx) = mpsc::channel();
        let session =
            start_unchecked(params(custom(addr), 2, 2), dir.to_str().unwrap(), tx).unwrap();
        let r = wait_done(&rx, Duration::from_secs(20)).unwrap();
        assert!(r.download_bps.is_some() && r.upload_bps.is_some() && r.latency.is_some());
        assert_eq!(r.server, addr.to_string());
        let csv = std::fs::read_to_string(&session.log_file).unwrap();
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.lines().nth(1).unwrap().contains(";iperf3;127.0.0.1:"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stop_ends_the_test_quickly_with_no_partial_numbers() {
        let addr = iperf::fake_server::spawn(false, false);
        let dir = log_dir("stop");
        let (tx, rx) = mpsc::channel();
        let session = start(params(custom(addr), 2, 30), dir.to_str().unwrap(), tx).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let t = Instant::now();
        session.stop();
        let r = wait_done(&rx, Duration::from_secs(2)).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2));
        assert!(r.download_bps.is_none() && r.upload_bps.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bad_settings_are_refused() {
        let dir = log_dir("bad");
        for (streams, secs) in [(0, 10), (17, 10), (4, 4), (4, 31)] {
            let (tx, _rx) = mpsc::channel();
            let p = params(Method::Cloudflare, streams, secs);
            assert!(start(p, dir.to_str().unwrap(), tx).is_err());
        }
        assert!(!dir.exists());
    }

    /// A full test through `start` (5 s per direction). Needs the internet:
    /// `cargo test --release -- --ignored real_speedtest --nocapture`
    fn real(method: Method, streams: u8, name: &str) {
        let dir = log_dir(name);
        let (tx, rx) = mpsc::channel();
        let _session = start(params(method, streams, 5), dir.to_str().unwrap(), tx).unwrap();
        let r = wait_done(&rx, Duration::from_secs(180)).unwrap();
        let mbps = |b: Option<f64>| b.map_or("-".into(), |b| format!("{:.1}", b / 1e6));
        println!(
            "{name} {}: down {} Mbit/s, up {} Mbit/s, latency {:?} jitter {:?}",
            r.server,
            mbps(r.download_bps),
            mbps(r.upload_bps),
            r.latency.map(|l| l.median),
            r.latency.map(|l| l.jitter),
        );
        assert!(r.download_bps.is_some() && r.upload_bps.is_some() && r.latency.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "needs network access"]
    fn real_speedtest_iperf() {
        real(Method::Iperf3 { server: None }, 4, "iperf");
    }

    #[test]
    #[ignore = "needs network access"]
    fn real_speedtest_cloudflare() {
        real(Method::Cloudflare, 2, "cloudflare");
    }
}
