//! MTR-style trace engine: the path is discovered once with the system
//! traceroute (unprivileged), then every responding hop is pinged
//! continuously so each hop gets live loss/latency statistics, like
//! WinMTR or PingPlotter.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Write as _};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::app::Event;
use crate::ping::PingErr;
use crate::util;

#[derive(Clone)]
pub struct HopInfo {
    pub hop: u8,
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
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
    /// Discovered path (sent again when hostnames are resolved).
    Hops { target: String, hops: Vec<HopInfo> },
    /// One probe result for one hop (full details go to the CSV log).
    Sample {
        target: String,
        hop: u8,
        status: ProbeStatus,
    },
}

type ChildMap = Arc<Mutex<HashMap<u64, Child>>>;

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

        let stop = stop.clone();
        let children = children.clone();
        let tx = tx.clone();
        let params = params.clone();
        handles.push(std::thread::spawn(move || {
            target_worker(
                idx as u64,
                target,
                params,
                discovery_file,
                csv_file,
                stop,
                children,
                tx,
            );
        }));
    }

    Ok(TraceSession {
        stop,
        children,
        handles,
        log_files,
    })
}

#[allow(clippy::too_many_arguments)]
fn target_worker(
    worker_id: u64,
    target: String,
    params: Arc<TraceParams>,
    mut discovery_file: File,
    csv_file: File,
    stop: Arc<AtomicBool>,
    children: ChildMap,
    tx: Sender<Event>,
) {
    let status = |message: String| {
        let _ = tx.send(Event::Trace(TraceEvent::Status {
            target: target.clone(),
            message,
        }));
    };

    let target_ip = match util::resolve_host(&target) {
        Ok(ip) => ip,
        Err(e) => {
            status(format!("error: {e}"));
            return;
        }
    };

    status(format!("discovering path (max {} hops)…", params.max_hops));
    if !params.source.is_default() {
        if let Some(note) = discovery_source_note() {
            status(note.to_string());
        }
    }

    // --- Path discovery via the system traceroute, numeric output only ---
    let mut hops: BTreeMap<u8, Option<IpAddr>> = BTreeMap::new();
    match spawn_traceroute(&target_ip.to_string(), params.max_hops, &params.source) {
        Err(e) => {
            status(e);
            return;
        }
        Ok(mut child) => {
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            children.lock().unwrap().insert(worker_id, child);

            if let Some(stdout) = stdout {
                // split(), not lines(): lines() fails on the first non-UTF-8
                // byte, and a localized tracert prints accented text.
                for line in BufReader::new(stdout).split(b'\n') {
                    let Ok(line) = line else { break };
                    let line = util::decode_console(&line);
                    let line = line.trim_end();
                    let _ = writeln!(discovery_file, "[{}] {line}", util::now_str());
                    if let Some((hop, ip)) = parse_hop_line(line) {
                        let entry = hops.entry(hop).or_insert(None);
                        if entry.is_none() {
                            *entry = ip;
                        }
                        let _ = tx.send(Event::Trace(TraceEvent::Hops {
                            target: target.clone(),
                            hops: build_hop_infos(&hops, target_ip),
                        }));
                    }
                }
            }
            if let Some(stderr) = stderr {
                for line in BufReader::new(stderr).split(b'\n') {
                    let Ok(line) = line else { break };
                    let line = util::decode_console(&line);
                    let line = line.trim_end();
                    if !line.trim().is_empty() {
                        let _ = writeln!(discovery_file, "[{}] [stderr] {line}", util::now_str());
                    }
                }
            }
            let _ = discovery_file.flush();
            if let Some(mut child) = children.lock().unwrap().remove(&worker_id) {
                let _ = child.wait();
            }
        }
    }

    if stop.load(Ordering::SeqCst) {
        status("stopped".to_string());
        return;
    }

    // Checked before build_hop_infos, which always appends the destination.
    if hops.is_empty() {
        status("path discovery produced no hops (see discovery log)".to_string());
        return;
    }
    let mut infos = build_hop_infos(&hops, target_ip);

    // --- Optional reverse DNS on each hop ---
    if params.resolve_names {
        status("resolving hop hostnames…".to_string());
        for info in &mut infos {
            // Each lookup can block for seconds: let Stop cut the loop short.
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if let Some(ip) = info.ip {
                info.hostname = dns_lookup::lookup_addr(&ip)
                    .ok()
                    .filter(|h| *h != ip.to_string());
            }
        }
    }
    let _ = tx.send(Event::Trace(TraceEvent::Hops {
        target: target.clone(),
        hops: infos.clone(),
    }));

    let responding = infos.iter().filter(|i| i.ip.is_some()).count();
    status(format!(
        "monitoring {responding} hop(s) every {:.1} s — silent hops (*) are not probed",
        params.probe_interval.as_secs_f64()
    ));

    // --- Continuous probing: one thread per responding hop ---
    let csv = Arc::new(Mutex::new(csv_file));
    let mut hop_handles = Vec::new();
    for info in infos {
        let Some(ip) = info.ip else { continue };
        let stop = stop.clone();
        let tx = tx.clone();
        let csv = csv.clone();
        let target = target.clone();
        let interval = params.probe_interval;
        let timeout = params.probe_timeout;
        let source = params.source.clone();
        let hop = info.hop;
        hop_handles.push(std::thread::spawn(move || {
            hop_worker(target, hop, ip, interval, timeout, source, csv, stop, tx);
        }));
    }
    for handle in hop_handles {
        let _ = handle.join();
    }
    status("stopped".to_string());
}

#[allow(clippy::too_many_arguments)]
fn hop_worker(
    target: String,
    hop: u8,
    ip: IpAddr,
    interval: Duration,
    timeout: Duration,
    source: crate::util::SourceConfig,
    csv: Arc<Mutex<File>>,
    stop: Arc<AtomicBool>,
    tx: Sender<Event>,
) {
    let backend = crate::ping::Backend::new(source);
    crate::ping::probe_loop(ip, interval, timeout, backend, &stop, |seq, _at, result| {
        let timestamp = util::now_str();
        let status = match result {
            Ok(rtt) => ProbeStatus::Ok { rtt },
            // Hop probes use the default size without Don't Fragment.
            Err(PingErr::Timeout | PingErr::TooBig) => ProbeStatus::Timeout,
            Err(PingErr::Other(msg)) => ProbeStatus::Error(msg),
        };

        let csv_line = match &status {
            ProbeStatus::Ok { rtt } => format!(
                "{timestamp};{target};{hop};{ip};{seq};OK;{:.3}",
                rtt.as_secs_f64() * 1000.0
            ),
            ProbeStatus::Timeout => format!("{timestamp};{target};{hop};{ip};{seq};TIMEOUT;"),
            ProbeStatus::Error(msg) => {
                format!(
                    "{timestamp};{target};{hop};{ip};{seq};ERROR: {};",
                    msg.replace(';', ",")
                )
            }
        };
        if let Ok(mut file) = csv.lock() {
            let _ = writeln!(file, "{csv_line}");
            let _ = file.flush();
        }

        let _ = tx.send(Event::Trace(TraceEvent::Sample {
            target: target.clone(),
            hop,
            status,
        }));
    });
}

/// Turns the discovered hop map into an ordered list, making sure the final
/// destination is always present (and probed) even when discovery was
/// truncated by the hop limit or by a non-responding tail.
fn build_hop_infos(hops: &BTreeMap<u8, Option<IpAddr>>, target_ip: IpAddr) -> Vec<HopInfo> {
    let mut infos: Vec<HopInfo> = hops
        .iter()
        .map(|(hop, ip)| HopInfo {
            hop: *hop,
            ip: *ip,
            hostname: None,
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
            hostname: None,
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
