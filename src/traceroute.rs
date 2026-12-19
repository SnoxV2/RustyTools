//! MTR-style trace engine: the path is discovered with the system traceroute
//! (unprivileged) and every responding hop is pinged continuously, so each
//! hop gets live loss/latency statistics, like WinMTR or PingPlotter.
//!
//! - Hops are listed as discovery prints them, but probing starts once the
//!   path is complete, for every hop at the same time: each hop then has the
//!   same number of probes, so their loss can be compared (#21).
//! - Hop names are resolved in their own thread, without holding up probing.
//! - The path is discovered again every `REDISCOVERY_INTERVAL`; a route
//!   change updates the hop list, starts probing the new addresses and
//!   retires the ones that left the path.
//!
//! Probes and their statistics are per address, not per hop number, so a
//! re-discovery that shifts the hop numbers keeps every address's history.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write as _};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::app::Event;
use crate::ping::PingErr;
use crate::util;

/// How often the path is discovered again, counted from the end of the
/// previous discovery.
pub const REDISCOVERY_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, PartialEq, Debug)]
pub struct HopInfo {
    pub hop: u8,
    pub ip: Option<IpAddr>,
    pub is_destination: bool,
}

pub enum ProbeStatus {
    Ok { rtt: Duration },
    Timeout,
    Error(String),
}

pub enum TraceEvent {
    /// Discovery progress / engine status, shown under the target header.
    Status { target: String, message: String },
    /// The current path: sent while the first discovery progresses, then
    /// whenever a re-discovery finds a different one.
    Hops { target: String, hops: Vec<HopInfo> },
    /// Reverse DNS name of a hop address.
    Hostname {
        target: String,
        ip: IpAddr,
        name: String,
    },
    /// One probe result for one hop address (full details go to the CSV log).
    Sample {
        target: String,
        ip: IpAddr,
        status: ProbeStatus,
    },
}

type ChildMap = Arc<Mutex<HashMap<u64, Child>>>;

/// Discovered path: hop number → responding address (None = silent hop).
type HopMap = BTreeMap<u8, Option<IpAddr>>;

pub struct TraceSession {
    stop: Arc<AtomicBool>,
    children: ChildMap,
    handles: Vec<JoinHandle<()>>,
    pub log_files: Vec<PathBuf>,
}

impl TraceSession {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut children) = self.children.lock() {
            for child in children.values_mut() {
                let _ = child.kill();
            }
        }
    }

    pub fn is_running(&self) -> bool {
        self.handles.iter().any(|h| !h.is_finished())
    }
}

pub struct TraceParams {
    pub max_hops: u8,
    pub probe_interval: Duration,
    pub probe_timeout: Duration,
    pub resolve_names: bool,
    pub source: crate::util::SourceConfig,
}

/// Everything the threads of one target share.
struct TargetCtx {
    /// Key of this target's running traceroute in `children`.
    id: u64,
    target: String,
    params: Arc<TraceParams>,
    stop: Arc<AtomicBool>,
    children: ChildMap,
    tx: Sender<Event>,
}

impl TargetCtx {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn send(&self, event: TraceEvent) {
        let _ = self.tx.send(Event::Trace(event));
    }

    fn status(&self, message: String) {
        self.send(TraceEvent::Status {
            target: self.target.clone(),
            message,
        });
    }

    fn monitoring_status(&self, infos: &[HopInfo]) -> String {
        let responding = infos.iter().filter(|i| i.ip.is_some()).count();
        format!(
            "monitoring {responding} hop(s) every {:.1} s — silent hops (*) are not probed; \
             path re-checked every {} s",
            self.params.probe_interval.as_secs_f64(),
            REDISCOVERY_INTERVAL.as_secs()
        )
    }
}

/// Starts one MTR-style monitoring thread per target.
pub fn start(
    targets: Vec<String>,
    params: TraceParams,
    log_dir: &str,
    tx: Sender<Event>,
) -> Result<TraceSession, String> {
    let dir = util::ensure_log_dir(log_dir, "traceroute")
        .map_err(|e| format!("failed to create log directory: {e}"))?;
    let stamp = util::now_file_str();
    let stop = Arc::new(AtomicBool::new(false));
    let children: ChildMap = Arc::new(Mutex::new(HashMap::new()));
    let params = Arc::new(params);
    let mut handles = Vec::new();
    let mut log_files = Vec::new();

    for (idx, target) in targets.into_iter().enumerate() {
        let safe = util::sanitize_filename(&target);
        let discovery_path = dir.join(format!("discovery_{stamp}_{safe}.log"));
        let csv_path = dir.join(format!("mtr_{stamp}_{safe}.csv"));
        let discovery_file = File::create(&discovery_path).map_err(|e| {
            format!(
                "failed to create log file {}: {e}",
                discovery_path.display()
            )
        })?;
        let mut csv_file = File::create(&csv_path)
            .map_err(|e| format!("failed to create log file {}: {e}", csv_path.display()))?;
        let _ = writeln!(csv_file, "timestamp;target;hop;ip;seq;status;rtt_ms");
        log_files.push(discovery_path);
        log_files.push(csv_path);

        let ctx = Arc::new(TargetCtx {
            id: idx as u64,
            target,
            params: params.clone(),
            stop: stop.clone(),
            children: children.clone(),
            tx: tx.clone(),
        });
        handles.push(std::thread::spawn(move || {
            target_worker(ctx, discovery_file, csv_file)
        }));
    }

    Ok(TraceSession {
        stop,
        children,
        handles,
        log_files,
    })
}

fn target_worker(ctx: Arc<TargetCtx>, mut discovery_file: File, csv_file: File) {
    let target_ip = match util::resolve_host(&ctx.target) {
        Ok(ip) => ip,
        Err(e) => {
            ctx.status(format!("error: {e}"));
            return;
        }
    };

    let mut probers = Probers::new(&ctx, csv_file);
    let mut path: HopMap = BTreeMap::new();
    let mut infos = build_hop_infos(&path, target_ip);
    show_hops(&ctx, &infos);

    ctx.status(format!(
        "discovering path (max {} hops)…",
        ctx.params.max_hops
    ));
    if !ctx.params.source.is_default() {
        if let Some(note) = discovery_source_note() {
            ctx.status(note.to_string());
        }
    }

    // First discovery: every hop line updates the list, not yet probed.
    let first = discover(&ctx, target_ip, &mut discovery_file, &mut |hops| {
        let current = build_hop_infos(hops, target_ip);
        if current != infos {
            infos = current;
            show_hops(&ctx, &infos);
        }
    });
    let rediscover = match first {
        _ if ctx.stopped() => false,
        Err(e) => {
            ctx.status(format!("{e} — probing the destination only"));
            false
        }
        Ok(hops) if hops.is_empty() => {
            ctx.status(
                "path discovery produced no hops (see discovery log) — probing the \
                 destination only"
                    .to_string(),
            );
            true
        }
        Ok(hops) => {
            path = hops;
            ctx.status(ctx.monitoring_status(&infos));
            true
        }
    };
    if !ctx.stopped() {
        probers.publish(&ctx, &infos);
    }

    let mut next_discovery = Instant::now() + REDISCOVERY_INTERVAL;
    while !ctx.stopped() {
        if rediscover && Instant::now() >= next_discovery {
            // A failed or stopped run keeps the current path.
            if let Ok(found) = discover(&ctx, target_ip, &mut discovery_file, &mut |_| {}) {
                let merged = merge_path(&path, &found);
                let merged_infos = build_hop_infos(&merged, target_ip);
                if !ctx.stopped() && merged_infos != infos {
                    let _ = writeln!(discovery_file, "[{}] path changed", util::now_log_str());
                    path = merged;
                    infos = merged_infos;
                    probers.publish(&ctx, &infos);
                    ctx.status(format!(
                        "path changed at {} — {}",
                        chrono::Local::now().format("%H:%M:%S"),
                        ctx.monitoring_status(&infos)
                    ));
                }
            }
            next_discovery = Instant::now() + REDISCOVERY_INTERVAL;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    probers.stop_all();
    ctx.status("stopped".to_string());
}

/// The probing threads of one target: one per hop address.
struct Probers {
    csv: Arc<Mutex<File>>,
    /// Current hop number of each probed address, for the CSV log.
    hop_of: Arc<Mutex<HashMap<IpAddr, u8>>>,
    running: HashMap<IpAddr, (Arc<AtomicBool>, JoinHandle<()>)>,
    /// Probers whose address left the path; joined by `stop_all`.
    retired: Vec<JoinHandle<()>>,
    /// Queue of the reverse DNS thread (when names are resolved).
    names: Option<Sender<IpAddr>>,
}

impl Probers {
    fn new(ctx: &Arc<TargetCtx>, csv: File) -> Self {
        Probers {
            csv: Arc::new(Mutex::new(csv)),
            hop_of: Arc::new(Mutex::new(HashMap::new())),
            running: HashMap::new(),
            retired: Vec::new(),
            names: ctx
                .params
                .resolve_names
                .then(|| spawn_resolver(ctx.clone())),
        }
    }

    /// Shows `infos` as the current path and makes the probed addresses
    /// match it: new addresses start, the ones that left the path stop.
    fn publish(&mut self, ctx: &Arc<TargetCtx>, infos: &[HopInfo]) {
        show_hops(ctx, infos);

        let mut hop_of = HashMap::new();
        for info in infos {
            if let Some(ip) = info.ip {
                hop_of.entry(ip).or_insert(info.hop);
            }
        }
        if let Ok(mut current) = self.hop_of.lock() {
            current.clone_from(&hop_of);
        }

        let gone: Vec<IpAddr> = self
            .running
            .keys()
            .filter(|ip| !hop_of.contains_key(ip))
            .copied()
            .collect();
        for ip in gone {
            if let Some((retire, handle)) = self.running.remove(&ip) {
                retire.store(true, Ordering::SeqCst);
                self.retired.push(handle);
            }
        }

        for ip in hop_of.into_keys() {
            if self.running.contains_key(&ip) {
                continue;
            }
            let retire = Arc::new(AtomicBool::new(false));
            let handle = {
                let (ctx, retire) = (ctx.clone(), retire.clone());
                let (csv, hop_of) = (self.csv.clone(), self.hop_of.clone());
                std::thread::spawn(move || hop_worker(ctx, ip, retire, csv, hop_of))
            };
            self.running.insert(ip, (retire, handle));
            if let Some(names) = &self.names {
                let _ = names.send(ip);
            }
        }
    }

    /// Stops every probe and waits for the threads (their log writes end).
    fn stop_all(self) {
        for (retire, _) in self.running.values() {
            retire.store(true, Ordering::SeqCst);
        }
        let handles = self.running.into_values().map(|(_, h)| h);
        for handle in handles.chain(self.retired) {
            let _ = handle.join();
        }
        // Dropping `names` ends the resolver thread after its current lookup.
    }
}

/// Shows `infos` as the current path, without changing what is probed.
fn show_hops(ctx: &TargetCtx, infos: &[HopInfo]) {
    ctx.send(TraceEvent::Hops {
        target: ctx.target.clone(),
        hops: infos.to_vec(),
    });
}

fn hop_worker(
    ctx: Arc<TargetCtx>,
    ip: IpAddr,
    retire: Arc<AtomicBool>,
    csv: Arc<Mutex<File>>,
    hop_of: Arc<Mutex<HashMap<IpAddr, u8>>>,
) {
    let target = &ctx.target;
    let params = &ctx.params;
    let backend = crate::ping::Backend::new(params.source.clone());
    crate::ping::probe_loop(
        ip,
        params.probe_interval,
        params.probe_timeout,
        backend,
        &retire,
        |seq, _at, result| {
            let timestamp = util::now_log_str();
            let status = match result {
                Ok(rtt) => ProbeStatus::Ok { rtt },
                // Hop probes use the default size without Don't Fragment.
                Err(PingErr::Timeout | PingErr::TooBig) => ProbeStatus::Timeout,
                Err(PingErr::Other(msg)) => ProbeStatus::Error(msg),
            };

            let hop = hop_of
                .lock()
                .ok()
                .and_then(|m| m.get(&ip).map(u8::to_string))
                .unwrap_or_default();
            let csv_line = match &status {
                ProbeStatus::Ok { rtt } => format!(
                    "{timestamp};{target};{hop};{ip};{seq};OK;{:.3}",
                    rtt.as_secs_f64() * 1000.0
                ),
                ProbeStatus::Timeout => {
                    format!("{timestamp};{target};{hop};{ip};{seq};TIMEOUT;")
                }
                ProbeStatus::Error(msg) => format!(
                    "{timestamp};{target};{hop};{ip};{seq};ERROR: {};",
                    msg.replace(';', ",")
                ),
            };
            if let Ok(mut file) = csv.lock() {
                let _ = writeln!(file, "{csv_line}");
                let _ = file.flush();
            }

            ctx.send(TraceEvent::Sample {
                target: target.clone(),
                ip,
                status,
            });
        },
    );
}

/// Reverse DNS of hop addresses, one at a time in its own thread (a lookup
/// can block for seconds). Ends when the returned sender is dropped.
fn spawn_resolver(ctx: Arc<TargetCtx>) -> Sender<IpAddr> {
    let (tx, rx) = channel::<IpAddr>();
    std::thread::spawn(move || {
        let mut seen = HashSet::new();
        for ip in rx {
            if ctx.stopped() {
                break;
            }
            if !seen.insert(ip) {
                continue;
            }
            let name = dns_lookup::lookup_addr(&ip)
                .ok()
                .filter(|h| *h != ip.to_string());
            if let Some(name) = name {
                ctx.send(TraceEvent::Hostname {
                    target: ctx.target.clone(),
                    ip,
                    name,
                });
            }
        }
    });
    tx
}

/// Runs the system traceroute once and returns the hops it printed.
/// `on_progress` gets the hops found so far after each hop line.
fn discover(
    ctx: &TargetCtx,
    target_ip: IpAddr,
    discovery_file: &mut File,
    on_progress: &mut dyn FnMut(&HopMap),
) -> Result<HopMap, String> {
    let _ = writeln!(
        discovery_file,
        "[{}] --- path discovery ---",
        util::now_log_str()
    );
    let mut child = spawn_traceroute(
        &target_ip.to_string(),
        ctx.params.max_hops,
        &ctx.params.source,
    )?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    {
        let mut children = ctx.children.lock().unwrap();
        // Stop may have come between the caller's check and the spawn.
        if ctx.stopped() {
            let _ = child.kill();
        }
        children.insert(ctx.id, child);
    }

    // stderr in its own thread: a tool filling the stderr pipe while we
    // only read stdout would block forever.
    let stderr_reader = stderr.map(|stderr| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = BufReader::new(stderr).read_to_end(&mut bytes);
            bytes
        })
    });

    let mut hops: HopMap = BTreeMap::new();
    if let Some(stdout) = stdout {
        // split(), not lines(): lines() fails on the first non-UTF-8 byte,
        // and a localized tracert prints accented text.
        for line in BufReader::new(stdout).split(b'\n') {
            let Ok(line) = line else { break };
            let line = util::decode_console(&line);
            let line = line.trim_end();
            let _ = writeln!(discovery_file, "[{}] {line}", util::now_log_str());
            if let Some((hop, ip)) = parse_hop_line(line) {
                let entry = hops.entry(hop).or_insert(None);
                if entry.is_none() {
                    *entry = ip;
                }
                on_progress(&hops);
            }
        }
    }
    if let Some(reader) = stderr_reader {
        let bytes = reader.join().unwrap_or_default();
        for line in util::decode_console(&bytes).lines() {
            if !line.trim().is_empty() {
                let _ = writeln!(
                    discovery_file,
                    "[{}] [stderr] {}",
                    util::now_log_str(),
                    line.trim_end()
                );
            }
        }
    }
    let _ = discovery_file.flush();
    if let Some(mut child) = ctx.children.lock().unwrap().remove(&ctx.id) {
        let _ = child.wait();
    }
    Ok(hops)
}

/// The path after a re-discovery: the new hops, except that a hop which
/// stayed silent this time keeps the address it answered with before (one
/// lost reply must not look like a route change). An empty result keeps
/// the old path.
fn merge_path(old: &HopMap, new: &HopMap) -> HopMap {
    if new.is_empty() {
        return old.clone();
    }
    new.iter()
        .map(|(hop, ip)| (*hop, ip.or_else(|| old.get(hop).copied().flatten())))
        .collect()
}

/// Turns the discovered hop map into an ordered list, making sure the final
/// destination is always present (and probed) even when discovery was
/// truncated by the hop limit or by a non-responding tail.
fn build_hop_infos(hops: &HopMap, target_ip: IpAddr) -> Vec<HopInfo> {
    let mut infos: Vec<HopInfo> = hops
        .iter()
        .map(|(hop, ip)| HopInfo {
            hop: *hop,
            ip: *ip,
            is_destination: *ip == Some(target_ip),
        })
        .collect();
    // Discovery stops at the destination: drop anything traceroute printed
    // after it (some implementations keep probing).
    if let Some(pos) = infos.iter().position(|i| i.is_destination) {
        infos.truncate(pos + 1);
    } else {
        let next = infos.last().map(|i| i.hop.saturating_add(1)).unwrap_or(1);
        infos.push(HopInfo {
            hop: next,
            ip: Some(target_ip),
            is_destination: true,
        });
    }
    infos
}

/// Parses one traceroute/tracert/tracepath output line into (hop, ip).
/// Works across locales: hop number is the first integer token, the hop
/// address is the first token that parses as an IP.
fn parse_hop_line(line: &str) -> Option<(u8, Option<IpAddr>)> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;
    let hop: u8 = first.trim_end_matches(':').parse().ok()?;
    if hop == 0 {
        return None;
    }
    for token in tokens {
        let t = token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | ','));
        if let Ok(ip) = t.parse::<IpAddr>() {
            return Some((hop, Some(ip)));
        }
    }
    Some((hop, None))
}

/// Platform note when the discovery tool cannot honor the source selection
/// (hop probing always honors it through our own ICMP sockets).
fn discovery_source_note() -> Option<&'static str> {
    #[cfg(windows)]
    {
        Some("note: tracert does not support source selection — discovery uses the default route; hop probing honors the source")
    }
    #[cfg(unix)]
    {
        None
    }
}

fn spawn_traceroute(
    target: &str,
    max_hops: u8,
    source: &crate::util::SourceConfig,
) -> Result<Child, String> {
    let candidates = traceroute_commands(target, max_hops, source);
    let mut last_err = String::new();
    for (prog, args) in &candidates {
        let mut cmd = util::os_command(prog);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        set_locale_c(&mut cmd);
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) => last_err = format!("`{prog}`: {e}"),
        }
    }
    Err(format!(
        "could not launch a traceroute ({last_err}). On Linux, install the `traceroute` \
         package (e.g. apt install traceroute)."
    ))
}

#[allow(unused_variables)]
fn set_locale_c(cmd: &mut Command) {
    #[cfg(unix)]
    cmd.env("LC_ALL", "C");
}

#[cfg(windows)]
fn traceroute_commands(
    target: &str,
    max_hops: u8,
    _source: &crate::util::SourceConfig,
) -> Vec<(String, Vec<String>)> {
    // tracert has no IPv4 source option; hop probing still honors the source.
    vec![(
        "tracert".to_string(),
        vec![
            "-d".to_string(),
            "-h".to_string(),
            max_hops.to_string(),
            "-w".to_string(),
            "1000".to_string(),
            target.to_string(),
        ],
    )]
}

#[cfg(unix)]
fn traceroute_commands(
    target: &str,
    max_hops: u8,
    source: &crate::util::SourceConfig,
) -> Vec<(String, Vec<String>)> {
    let mut traceroute_args = vec![
        "-n".to_string(),
        "-m".to_string(),
        max_hops.to_string(),
        "-w".to_string(),
        "2".to_string(),
    ];
    if let Some(ip) = source.ip {
        traceroute_args.extend(["-s".to_string(), ip.to_string()]);
    }
    if let Some(iface) = &source.iface {
        traceroute_args.extend(["-i".to_string(), iface.name.clone()]);
    }
    traceroute_args.push(target.to_string());
    vec![
        ("traceroute".to_string(), traceroute_args),
        // tracepath is the fallback on Linux when traceroute is not
        // installed (no source options; hop probing still honors them).
        (
            "tracepath".to_string(),
            vec![
                "-n".to_string(),
                "-m".to_string(),
                max_hops.to_string(),
                target.to_string(),
            ],
        ),
    ]
}

/// For each hop, the loss that carries on to every later hop (the minimum
/// from this hop to the destination). Real loss at a router also hits all
/// the hops behind it; loss seen only at one intermediate hop is that router
/// rate-limiting its own ICMP replies. Silent hops (`None`) are skipped.
pub fn carried_loss(losses: &[Option<f64>]) -> Vec<Option<f64>> {
    let mut min_after = f64::INFINITY;
    let mut out: Vec<Option<f64>> = losses
        .iter()
        .rev()
        .map(|loss| {
            loss.map(|l| {
                min_after = min_after.min(l);
                min_after
            })
        })
        .collect();
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_only_on_an_intermediate_hop_is_not_carried() {
        // Hop 2 drops replies (rate limit), hop 3 silent, destination fine.
        let carried = carried_loss(&[Some(0.0), Some(40.0), None, Some(0.0)]);
        assert_eq!(carried, vec![Some(0.0), Some(0.0), None, Some(0.0)]);

        // Real loss from hop 2 onwards carries to the destination.
        let carried = carried_loss(&[Some(0.0), Some(12.0), Some(15.0), Some(10.0)]);
        assert_eq!(carried, vec![Some(0.0), Some(10.0), Some(10.0), Some(10.0)]);
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn hop_lines_across_tools_and_locales() {
        // Windows tracert, English and French.
        assert_eq!(
            parse_hop_line("  1    <1 ms    <1 ms    <1 ms  192.168.1.254"),
            Some((1, ip("192.168.1.254")))
        );
        assert_eq!(
            parse_hop_line(
                "  2     *        *        *     Délai d'attente de la demande dépassé."
            ),
            Some((2, None))
        );
        assert_eq!(
            parse_hop_line(
                "  1  192.168.1.254  rapports\u{a0}: Impossible de joindre l'hôte de destination."
            ),
            Some((1, ip("192.168.1.254")))
        );
        assert_eq!(
            parse_hop_line(
                "Détermination de l'itinéraire vers 8.8.8.8 avec un maximum de 30 sauts."
            ),
            None
        );
        // Unix traceroute and tracepath.
        assert_eq!(
            parse_hop_line(" 3  10.0.0.1  1.2 ms  1.1 ms  1.0 ms"),
            Some((3, ip("10.0.0.1")))
        );
        assert_eq!(
            parse_hop_line("traceroute to 8.8.8.8 (8.8.8.8), 30 hops max"),
            None
        );
        assert_eq!(
            parse_hop_line(" 1:  192.168.1.1   0.5ms"),
            Some((1, ip("192.168.1.1")))
        );
        assert_eq!(parse_hop_line(" 1?: [LOCALHOST]  pmtu 1500"), None);
    }

    #[test]
    fn hop_list_ends_at_the_destination() {
        let target: IpAddr = "8.8.8.8".parse().unwrap();
        let mut hops = BTreeMap::new();

        // Before discovery: the destination alone, so it is probed at once.
        let infos = build_hop_infos(&hops, target);
        assert_eq!(infos.len(), 1);
        assert!(infos[0].is_destination);

        hops.insert(1, ip("192.168.1.254"));
        hops.insert(2, None);

        // Destination not reached: it is appended so it is still probed.
        let infos = build_hop_infos(&hops, target);
        assert_eq!(infos.len(), 3);
        assert!(infos[2].is_destination && infos[2].hop == 3);

        // Destination reached: anything printed after it is dropped.
        hops.insert(3, Some(target));
        hops.insert(4, ip("10.9.9.9"));
        let infos = build_hop_infos(&hops, target);
        assert_eq!(infos.len(), 3);
        assert!(infos[2].is_destination);
    }

    /// End-to-end run against a public address. Not part of the CI run:
    /// `cargo test -- --ignored --nocapture live_trace`.
    #[test]
    #[ignore = "needs network access"]
    fn live_trace_probes_every_hop_together_and_stops_quickly() {
        let (tx, rx) = channel();
        let dir = std::env::temp_dir().join(format!("rt_live_trace_{}", std::process::id()));
        let params = TraceParams {
            max_hops: 30,
            probe_interval: Duration::from_millis(500),
            probe_timeout: Duration::from_secs(1),
            resolve_names: true,
            source: Default::default(),
        };
        let session = start(vec!["8.8.8.8".into()], params, dir.to_str().unwrap(), tx).unwrap();
        let begun = Instant::now();
        let (mut first_sample, mut discovered) = (None, None);
        let (mut samples, mut names, mut hops) = (0, 0, 0);
        let mut sent: HashMap<IpAddr, u32> = HashMap::new();
        while begun.elapsed() < Duration::from_secs(120) {
            if discovered.is_some_and(|d: Duration| begun.elapsed() > d + Duration::from_secs(5)) {
                break;
            }
            let Ok(Event::Trace(ev)) = rx.recv_timeout(Duration::from_millis(100)) else {
                continue;
            };
            match ev {
                TraceEvent::Sample { ip, .. } => {
                    *sent.entry(ip).or_default() += 1;
                    samples += 1;
                    first_sample.get_or_insert(begun.elapsed());
                }
                TraceEvent::Status { message, .. } => {
                    eprintln!("[{:>5.1} s] {message}", begun.elapsed().as_secs_f64());
                    if message.starts_with("monitoring") {
                        discovered.get_or_insert(begun.elapsed());
                    }
                }
                TraceEvent::Hops { hops: h, .. } => hops = h.len(),
                TraceEvent::Hostname { .. } => names += 1,
            }
        }
        let stopping = Instant::now();
        session.stop();
        while session.is_running() && stopping.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!(
            "first sample {first_sample:?}, discovery {discovered:?}, {samples} samples, \
             {hops} hops, {names} names, stopped in {:?}, probes per hop {sent:?}",
            stopping.elapsed()
        );
        assert!(!session.is_running(), "the session must stop within 5 s");
        let first = first_sample.expect("the destination must be probed");
        let discovered = discovered.expect("the path must be discovered");
        assert!(first >= discovered, "probing must wait for the whole path");
        let (fewest, most) = (sent.values().min(), sent.values().max());
        assert!(
            most.unwrap() - fewest.unwrap() <= 1,
            "every hop starts together"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rediscovery_keeps_addresses_of_hops_silent_this_time() {
        let old = BTreeMap::from([
            (1, ip("192.168.1.254")),
            (2, ip("10.0.0.1")),
            (3, ip("8.8.8.8")),
        ]);

        // Hop 2 did not answer this run: not a route change.
        let new = BTreeMap::from([(1, ip("192.168.1.254")), (2, None), (3, ip("8.8.8.8"))]);
        assert_eq!(merge_path(&old, &new), old);

        // Hop 2 answered with another router: the route changed.
        let new = BTreeMap::from([
            (1, ip("192.168.1.254")),
            (2, ip("10.0.0.9")),
            (3, ip("8.8.8.8")),
        ]);
        assert_eq!(merge_path(&old, &new), new);

        // A failed run (no hops) keeps the known path.
        assert_eq!(merge_path(&old, &BTreeMap::new()), old);
    }
}
