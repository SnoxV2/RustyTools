//! Speedtest core: the types shared by the iperf3 client and the UI, and the
//! math that turns raw measurements into the
//! figures shown: latency median and jitter, and throughput that leaves out
//! the TCP ramp-up. `start` runs a test (latency, download, upload) in a
//! background thread and logs each finished test to a CSV file.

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

mod iperf;

pub use iperf::FR_SERVERS;
use iperf::{IperfError, Mode};

pub const STREAMS: RangeInclusive<u8> = 1..=16;
/// Seconds per direction.
pub const DURATION_S: RangeInclusive<u64> = 5..=30;
/// How often the live graph gets a point.
const SAMPLE_EVERY: Duration = Duration::from_millis(250);
/// How often a phase checks whether its workers have ended.
const POLL: Duration = Duration::from_millis(20);
const IPERF_CONNECTS: usize = 5;
/// How often the latency is probed while a test loads the line.
const LOAD_PROBE_EVERY: Duration = Duration::from_millis(250);
/// Total UDP target rate per direction, Mbit/s.
pub const UDP_MBPS: RangeInclusive<u32> = 1..=10_000;
/// The error of a part that `stop` cut short (never shown as a failure).
const STOPPED: &str = "Stopped.";
const ALL_BUSY: &str = "The public iperf3 servers tried are all busy. Try again later, \
     pick another server or enter your own.";

pub enum Server {
    /// The first free server of `FR_SERVERS`.
    Auto,
    /// One `FR_SERVERS` host, on any free port of its range.
    Public(&'static str),
    /// iperf3 `host[:port]`.
    Custom(String),
}

pub struct SpeedParams {
    pub server: Server,
    pub streams: u8,
    pub duration: Duration,
    /// UDP at this total rate (Mbit/s) instead of TCP.
    pub udp_mbps: Option<u32>,
    /// Download and upload at the same time (iperf3 `--bidir`).
    pub bidir: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Phase {
    Download,
    Upload,
}

#[derive(Clone, Copy, Debug)]
pub struct Latency {
    pub median: Duration,
    pub jitter: Duration,
}

/// What the receiving side of a UDP direction saw, as iperf3 counts it:
/// `packets` is the highest sequence number received.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UdpStats {
    pub packets: u64,
    pub lost: u64,
    /// `None`: not reported (esnet servers do not send it).
    pub out_of_order: Option<u64>,
    pub jitter: Duration,
}

impl UdpStats {
    pub fn loss_pct(&self) -> f64 {
        if self.packets == 0 {
            0.0
        } else {
            self.lost as f64 * 100.0 / self.packets as f64
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpeedResult {
    pub server: String,
    /// "TCP", "UDP 100 Mbit/s", with ", both at once" for `bidir`.
    pub test: String,
    /// Idle latency, before the test.
    pub latency: Option<Latency>,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    /// Latency while downloading / uploading (both at once: the same).
    pub download_latency: Option<Latency>,
    pub upload_latency: Option<Latency>,
    pub download_udp: Option<UdpStats>,
    pub upload_udp: Option<UdpStats>,
}

// A handful of events per test: the size of `Done` does not matter.
#[allow(clippy::large_enum_variant)]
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
    /// Server mode: one line per test served.
    Served(String),
}

/// iperf3's port, and the default of a custom server.
pub const IPERF_PORT: u16 = iperf::DEFAULT_PORT;

pub struct ServerSession {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl ServerSession {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }
}

/// Server mode: serves iperf3 tests on `ip:port` (0.0.0.0 = every IPv4
/// interface) in a background thread, until stopped.
pub fn start_server(
    ip: std::net::IpAddr,
    port: u16,
    tx: Sender<Event>,
) -> Result<ServerSession, String> {
    let listener = std::net::TcpListener::bind((ip, port))
        .map_err(|e| format!("Cannot listen on {}: {e}", host_port(&ip.to_string(), port)))?;
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            iperf::serve(listener, &stop, &|line| send(&tx, SpeedEvent::Served(line)));
        })
    };
    Ok(ServerSession { stop, handle })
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

/// Bits per second between the last point at or before `ramp_s` after the
/// first bytes (setup time before them is not ramp-up) and the final point.
/// `points` are (seconds since phase start, total bytes so far).
pub(crate) fn trimmed_bps(points: &[(f64, u64)], ramp_s: f64) -> Option<f64> {
    let &(first, _) = points.iter().find(|(_, b)| *b > 0)?;
    let &(t0, b0) = points.iter().rev().find(|(t, _)| *t <= first + ramp_s)?;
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
    if params.udp_mbps.is_some_and(|m| !UDP_MBPS.contains(&m)) {
        return Err(format!(
            "The UDP rate must be between {} and {} Mbit/s.",
            UDP_MBPS.start(),
            UDP_MBPS.end()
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
        "timestamp;server;test;download_mbps;upload_mbps;latency_ms;jitter_ms;download_latency_ms;upload_latency_ms;download_loss_pct;upload_loss_pct;download_udp_jitter_ms;upload_udp_jitter_ms"
    );

    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let result = iperf_test(&params, &stop, &tx);
            // Only finished tests are logged.
            if let (Ok(r), false) = (&result, stopped(&stop)) {
                log_result(&mut file, r);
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

fn log_result(file: &mut File, r: &SpeedResult) {
    let mbps = |bps: Option<f64>| bps.map(|b| format!("{:.2}", b / 1e6)).unwrap_or_default();
    let ms = |d: Option<Duration>| {
        d.map(|d| format!("{:.3}", d.as_secs_f64() * 1000.0))
            .unwrap_or_default()
    };
    let loss = |u: Option<UdpStats>| {
        u.map(|u| format!("{:.3}", u.loss_pct()))
            .unwrap_or_default()
    };
    let _ = writeln!(
        file,
        "{};{};{};{};{};{};{};{};{};{};{};{};{}",
        util::now_log_str(),
        r.server,
        r.test,
        mbps(r.download_bps),
        mbps(r.upload_bps),
        ms(r.latency.map(|l| l.median)),
        ms(r.latency.map(|l| l.jitter)),
        ms(r.download_latency.map(|l| l.median)),
        ms(r.upload_latency.map(|l| l.median)),
        loss(r.download_udp),
        loss(r.upload_udp),
        ms(r.download_udp.map(|u| u.jitter)),
        ms(r.upload_udp.map(|u| u.jitter)),
    );
    let _ = file.flush();
}

/// One direction's figures.
struct Part {
    bps: f64,
    udp: Option<UdpStats>,
}

/// The result: `None` for each failed part, named in a status line. The
/// latency under load of a failed part is left out too.
fn finish(
    tx: &Sender<Event>,
    server: String,
    p: &SpeedParams,
    latency: Latency,
    download: Result<Part, String>,
    upload: Result<Part, String>,
    loaded: [Option<Latency>; 2],
) -> Result<SpeedResult, String> {
    let failures = [
        ("Download", download.as_ref().err()),
        ("Upload", upload.as_ref().err()),
    ];
    for (part, e) in failures {
        if let Some(e) = e.filter(|e| *e != STOPPED) {
            status(tx, format!("{part} failed: {e}"));
        }
    }
    let (download, upload) = (download.ok(), upload.ok());
    let proto = p
        .udp_mbps
        .map_or("TCP".to_string(), |m| format!("UDP {m} Mbit/s"));
    Ok(SpeedResult {
        server,
        test: if p.bidir {
            format!("{proto}, both at once")
        } else {
            proto
        },
        latency: Some(latency),
        download_bps: download.as_ref().map(|d| d.bps),
        upload_bps: upload.as_ref().map(|u| u.bps),
        download_latency: download.as_ref().and(loaded[0]),
        upload_latency: upload.as_ref().and(loaded[1]),
        download_udp: download.and_then(|d| d.udp),
        upload_udp: upload.and_then(|u| u.udp),
    })
}

/// Runs `work` while sampling the live counters of `series` every 250 ms for
/// the graph. Returns its result (`None` if it panicked) and, per series, the
/// (seconds, total bytes) points up to `duration`, for `trimmed_bps`.
fn sampled<T: Send>(
    series: &[(Phase, &AtomicU64)],
    duration: Duration,
    tx: &Sender<Event>,
    work: impl FnOnce() -> T + Send,
) -> (Option<T>, Vec<Vec<(f64, u64)>>) {
    let start = Instant::now();
    let mut points: Vec<Vec<(f64, u64)>> = series.iter().map(|_| vec![(0.0, 0)]).collect();
    let result = std::thread::scope(|s| {
        let handle = s.spawn(work);
        let mut next = start + SAMPLE_EVERY;
        // Stops at the first point at or past the deadline: an iperf3 test
        // still exchanges results after it, with no data moving.
        let mut sampling = true;
        while !handle.is_finished() {
            std::thread::sleep(POLL);
            if !sampling || Instant::now() < next {
                continue;
            }
            next += SAMPLE_EVERY;
            let t = start.elapsed().as_secs_f64();
            for (&(phase, counter), pts) in series.iter().zip(&mut points) {
                let total = counter.load(Ordering::Relaxed);
                let (t0, b0) = pts[pts.len() - 1];
                pts.push((t, total));
                // Nothing to draw before the first bytes (e.g. a busy server).
                if total > 0 {
                    let bps = total.saturating_sub(b0) as f64 * 8.0 / (t - t0);
                    send(tx, SpeedEvent::Sample { phase, t, bps });
                }
            }
            sampling = t < duration.as_secs_f64();
        }
        if sampling {
            // The test ended before the next point: count its last bytes.
            let t = start.elapsed().as_secs_f64();
            for (&(_, counter), pts) in series.iter().zip(&mut points) {
                pts.push((t, counter.load(Ordering::Relaxed)));
            }
        }
        handle.join().ok()
    });
    (result, points)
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

/// Latency while a test loads the line (a full queue on the way shows up
/// here, not in the idle latency): a TCP connect to the server every 250 ms
/// after the first second, until `done`.
fn loaded_latency(addr: SocketAddr, done: &AtomicBool) -> Option<Latency> {
    let start = Instant::now();
    let mut times = Vec::new();
    while !done.load(Ordering::Relaxed) {
        let t = Instant::now();
        if start.elapsed().as_secs_f64() >= RAMP_S {
            times.extend(iperf::connect_times(addr, 1));
        }
        std::thread::sleep(LOAD_PROBE_EVERY.saturating_sub(t.elapsed()));
    }
    latency_stats(&times)
}

/// An iperf3 run, each direction's graph points (download first) and the
/// latency under load.
type RunResult = (
    Result<iperf::Outcome, IperfError>,
    Vec<Vec<(f64, u64)>>,
    Option<Latency>,
);

/// One iperf3 run in the live graph, with the latency probed meanwhile.
/// The caller drops a partial count after a stop.
fn iperf_run(
    mode: Mode,
    addr: SocketAddr,
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> RunResult {
    let spec = iperf::Spec {
        mode,
        streams: p.streams,
        duration: p.duration,
        udp_bps: p.udp_mbps.map(|m| u64::from(m) * 1_000_000),
    };
    let live = iperf::Live::default();
    let download = (Phase::Download, &live.received);
    let upload = (Phase::Upload, &live.sent);
    let series = match mode {
        Mode::Download => vec![download],
        Mode::Upload => vec![upload],
        Mode::Both => vec![download, upload],
    };
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let prober = s.spawn(|| loaded_latency(addr, &done));
        let (result, points) = sampled(&series, p.duration, tx, || {
            iperf::run_test(addr, &spec, stop, &live)
        });
        done.store(true, Ordering::Relaxed);
        let loaded = prober.join().ok().flatten();
        let result =
            result.unwrap_or_else(|| Err(IperfError::Failed("test thread panicked".to_string())));
        (result, points, loaded)
    })
}

/// The download's figures: TCP leaves out the ramp-up (`points`), UDP counts
/// what arrived over the test time.
fn download_part(
    o: &iperf::Outcome,
    points: &[(f64, u64)],
    p: &SpeedParams,
) -> Result<Part, String> {
    let m = o.download.as_ref().ok_or("no download in the results")?;
    let bps = match m.udp {
        Some(_) => m.bytes as f64 * 8.0 / p.duration.as_secs_f64(),
        None => trimmed_bps(points, RAMP_S).ok_or("too short to measure")?,
    };
    Ok(Part { bps, udp: m.udp })
}

/// The upload's figures: the server's count over the test time.
fn upload_part(o: &iperf::Outcome, p: &SpeedParams) -> Result<Part, String> {
    let m = o.upload.as_ref().ok_or("no upload in the results")?;
    Ok(Part {
        bps: m.bytes as f64 * 8.0 / p.duration.as_secs_f64(),
        udp: m.udp,
    })
}

/// `host:port`, with an IPv6 host in brackets.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn iperf_error(host: &str, port: u16, e: IperfError) -> String {
    let at = host_port(host, port);
    match e {
        IperfError::Busy => format!("{at} is busy"),
        IperfError::UdpBlocked => {
            format!("{at}: no UDP reply from the server (UDP blocked on the way?)")
        }
        IperfError::Failed(e) => format!("{at}: {e}"),
    }
}

fn iperf_test(
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> Result<SpeedResult, String> {
    let candidates = iperf::candidates(&p.server)?;
    let public = !matches!(p.server, Server::Custom(_));
    iperf_test_on(&candidates, public, p, stop, tx)
}

/// A public server (`auto`: Auto or one chosen host) tries the candidates in
/// turn until one takes the first run (the download, or both directions at
/// once). A busy server, or one that fails during the test (a busy server
/// may just reset the connection), moves on to the next port; a host that
/// cannot be resolved or reached is skipped with all its ports. A custom
/// server stops at its first error.
fn iperf_test_on(
    candidates: &[(String, u16)],
    auto: bool,
    p: &SpeedParams,
    stop: &AtomicBool,
    tx: &Sender<Event>,
) -> Result<SpeedResult, String> {
    fn stopped_err<T>() -> Result<T, String> {
        Err(STOPPED.to_string())
    }
    let (first_mode, first_label) = if p.bidir {
        (Mode::Both, "Download and upload with")
    } else {
        (Mode::Download, "Download from")
    };

    // Latency then the first run, on the first candidate that takes it.
    let mut last_error = String::new();
    let mut any_busy = false;
    let mut dead_hosts: Vec<&str> = Vec::new();
    let mut chosen = None;
    for (host, port) in candidates {
        if stopped(stop) {
            break;
        }
        if dead_hosts.contains(&host.as_str()) {
            continue;
        }
        let at = host_port(host, *port);
        let ip = match util::resolve_host(host) {
            Ok(ip) => ip,
            Err(e) => {
                last_error = format!("{host}: {e}");
                if !auto {
                    return Err(last_error);
                }
                dead_hosts.push(host);
                continue;
            }
        };
        let addr = SocketAddr::new(ip, *port);
        status(tx, format!("Latency to {at}…"));
        let Some(latency) = connect_latency(addr) else {
            last_error = format!("cannot connect to {at}");
            if !auto {
                return Err(last_error);
            }
            dead_hosts.push(host);
            continue;
        };
        status(tx, format!("{first_label} {at}…"));
        let (result, points, loaded) = iperf_run(first_mode, addr, p, stop, tx);
        let first = match result {
            _ if stopped(stop) => stopped_err(),
            Ok(outcome) => Ok((outcome, points)),
            Err(e) => {
                any_busy |= matches!(e, IperfError::Busy);
                // Another port of the same host would not get through either.
                if matches!(e, IperfError::UdpBlocked) {
                    dead_hosts.push(host);
                }
                last_error = iperf_error(host, *port, e);
                if auto {
                    continue;
                }
                Err(last_error.clone())
            }
        };
        chosen = Some((host, ip, *port, latency, first, loaded));
        break;
    }
    let Some((host, ip, port, latency, first, loaded)) = chosen else {
        if stopped(stop) {
            return Err(STOPPED.to_string());
        }
        if any_busy {
            return Err(ALL_BUSY.to_string());
        }
        return Err(format!(
            "Cannot reach the public iperf3 server (last error: {last_error})."
        ));
    };
    let server = host_port(host, port);
    send(tx, SpeedEvent::Server(server.clone()));
    let first = first.as_ref().map_err(Clone::clone);
    let download = first
        .clone()
        .and_then(|(o, points)| download_part(o, &points[0], p));

    let (upload, upload_loaded) = if p.bidir {
        (first.and_then(|(o, _)| upload_part(o, p)), loaded)
    } else {
        // Upload on the same server; Auto falls back to the host's other ports.
        let ports = std::iter::once(port).chain(
            candidates
                .iter()
                .filter(|(h, p)| h == host && *p != port)
                .map(|(_, p)| *p),
        );
        let mut upload = stopped_err();
        let mut upload_loaded = None;
        for port in ports {
            if stopped(stop) {
                upload = stopped_err();
                break;
            }
            status(tx, format!("Upload to {}…", host_port(host, port)));
            let (result, _, l) = iperf_run(Mode::Upload, SocketAddr::new(ip, port), p, stop, tx);
            upload = match result {
                _ if stopped(stop) => stopped_err(),
                Ok(outcome) => upload_part(&outcome, p),
                Err(e) => Err(iperf_error(host, port, e)),
            };
            upload_loaded = l;
            if upload.is_ok() || stopped(stop) || !auto {
                break;
            }
        }
        (upload, upload_loaded)
    };
    finish(
        tx,
        server,
        p,
        latency,
        download,
        upload,
        [loaded, upload_loaded],
    )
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
        assert_eq!(trimmed_bps(&[(0.0, 0), (1.0, 0), (2.0, 0)], RAMP_S), None);
    }

    #[test]
    fn the_ramp_up_second_starts_with_the_first_bytes() {
        // 1.5 s of setup with no data, then the same transfer as above.
        let pts = [
            (0.0, 0),
            (0.5, 0),
            (1.0, 0),
            (1.5, 100_000),
            (2.5, 500_000),
            (4.5, 25_500_000),
            (6.5, 50_500_000),
        ];
        assert_eq!(trimmed_bps(&pts, RAMP_S), Some(100_000_000.0));
    }

    fn params(server: Server, streams: u8, secs: u64) -> SpeedParams {
        SpeedParams {
            server,
            streams,
            duration: Duration::from_secs(secs),
            udp_mbps: None,
            bidir: false,
        }
    }

    /// The whole flow, UDP both at once, against our own server: both
    /// directions with their loss, the latency under load, the CSV row.
    #[test]
    fn a_udp_test_both_at_once_reports_everything() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_stop = Arc::new(AtomicBool::new(false));
        {
            let stop = server_stop.clone();
            std::thread::spawn(move || iperf::serve(listener, &stop, &|_| {}));
        }
        let dir = log_dir("udp_bidir");
        let (tx, rx) = mpsc::channel();
        let p = SpeedParams {
            udp_mbps: Some(20),
            bidir: true,
            ..params(custom(addr), 2, 2)
        };
        let session = start_unchecked(p, dir.to_str().unwrap(), tx).unwrap();
        let r = wait_done(&rx, Duration::from_secs(20)).unwrap();
        server_stop.store(true, Ordering::Relaxed);
        assert_eq!(r.test, "UDP 20 Mbit/s, both at once");
        for (bps, udp, loaded) in [
            (r.download_bps, r.download_udp, r.download_latency),
            (r.upload_bps, r.upload_udp, r.upload_latency),
        ] {
            let mbps = bps.unwrap() / 1e6;
            assert!((10.0..30.0).contains(&mbps), "{mbps}");
            assert!(udp.unwrap().loss_pct() < 5.0);
            assert!(loaded.is_some());
        }
        let csv = std::fs::read_to_string(&session.log_file).unwrap();
        let row = csv.lines().nth(1).unwrap();
        assert!(row.contains(";UDP 20 Mbit/s, both at once;"), "{row}");
        assert_eq!(row.split(';').count(), 13);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn custom(addr: SocketAddr) -> Server {
        Server::Custom(addr.to_string())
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
        assert!(csv.lines().nth(1).unwrap().contains(";127.0.0.1:"));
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
        // A stopped test is not logged: header only.
        let csv = std::fs::read_to_string(&session.log_file).unwrap();
        assert_eq!(csv.lines().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `iperf_test_on` in Auto mode over `addrs`, and the status lines sent.
    fn auto_on(addrs: &[SocketAddr]) -> (Result<SpeedResult, String>, Vec<String>) {
        let list: Vec<(String, u16)> = addrs
            .iter()
            .map(|a| (a.ip().to_string(), a.port()))
            .collect();
        let (tx, rx) = mpsc::channel();
        let stop = AtomicBool::new(false);
        let p = params(Server::Auto, 1, 2);
        let r = iperf_test_on(&list, true, &p, &stop, &tx);
        let statuses = rx
            .try_iter()
            .filter_map(|e| match e {
                Event::Speed(SpeedEvent::Status(s)) => Some(s),
                _ => None,
            })
            .collect();
        (r, statuses)
    }

    fn closed_port() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[test]
    fn auto_moves_past_a_busy_server() {
        let busy = iperf::fake_server::spawn(true, false);
        let healthy = iperf::fake_server::spawn(false, false);
        let r = auto_on(&[busy, healthy]).0.unwrap();
        assert_eq!(r.server, healthy.to_string());
        assert!(r.download_bps.is_some() && r.upload_bps.is_some());
    }

    #[test]
    fn auto_with_every_server_busy_says_so() {
        let busy = [
            iperf::fake_server::spawn(true, false),
            iperf::fake_server::spawn(true, false),
        ];
        assert_eq!(auto_on(&busy).0.unwrap_err(), ALL_BUSY);
    }

    #[test]
    fn auto_skips_an_unreachable_host_and_says_so() {
        let (r, statuses) = auto_on(&[closed_port(), closed_port()]);
        let e = r.unwrap_err();
        assert!(
            e.starts_with(
                "Cannot reach the public iperf3 server (last error: cannot connect to 127.0.0.1:"
            ),
            "{e}"
        );
        // The host's second port is not tried.
        let tried = statuses
            .iter()
            .filter(|s| s.starts_with("Latency to"))
            .count();
        assert_eq!(tried, 1, "{statuses:?}");
    }

    #[test]
    fn ipv6_hosts_get_brackets() {
        assert_eq!(host_port("::1", 5201), "[::1]:5201");
        assert_eq!(host_port("srv.lan", 5201), "srv.lan:5201");
    }

    #[test]
    fn bad_settings_are_refused() {
        let dir = log_dir("bad");
        for (streams, secs) in [(0, 10), (17, 10), (4, 4), (4, 31)] {
            let (tx, _rx) = mpsc::channel();
            let p = params(Server::Auto, streams, secs);
            assert!(start(p, dir.to_str().unwrap(), tx).is_err());
        }
        assert!(!dir.exists());
    }

    /// A full test through `start` (5 s per direction). Needs the internet:
    /// `cargo test --release -- --ignored real_speedtest --nocapture`
    fn real(p: SpeedParams, name: &str) {
        let dir = log_dir(name);
        let (tx, rx) = mpsc::channel();
        let _session = start(p, dir.to_str().unwrap(), tx).unwrap();
        let r = wait_done(&rx, Duration::from_secs(180)).unwrap();
        let mbps = |b: Option<f64>| b.map_or("-".into(), |b| format!("{:.1}", b / 1e6));
        println!(
            "{name} {} [{}]: down {} Mbit/s, up {} Mbit/s, latency {:?} jitter {:?}, under load {:?} / {:?}, udp {:?} / {:?}",
            r.server,
            r.test,
            mbps(r.download_bps),
            mbps(r.upload_bps),
            r.latency.map(|l| l.median),
            r.latency.map(|l| l.jitter),
            r.download_latency.map(|l| l.median),
            r.upload_latency.map(|l| l.median),
            r.download_udp,
            r.upload_udp,
        );
        assert!(r.download_bps.is_some() && r.upload_bps.is_some() && r.latency.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "needs network access"]
    fn real_speedtest_iperf() {
        real(params(Server::Auto, 4, 5), "iperf");
    }

    #[test]
    #[ignore = "needs network access"]
    fn real_speedtest_one_public_server() {
        real(params(Server::Public("iperf3.moji.fr"), 4, 5), "moji");
    }

    #[test]
    #[ignore = "needs network access"]
    fn real_speedtest_udp_both_at_once() {
        let p = SpeedParams {
            udp_mbps: Some(50),
            bidir: true,
            ..params(Server::Auto, 4, 5)
        };
        real(p, "udp-both");
    }
}
