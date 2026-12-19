//! DNS lookup feature: resolves names (or reverse-resolves IPs) using the
//! system resolver and/or a list of custom DNS servers, so answers from
//! different servers can be compared (e.g. 8.8.8.8 vs a local AD).

use std::fs::File;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::net::SocketAddr;

use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::RecordType;

use crate::app::Event;
use crate::util;

pub const RECORD_TYPES: [&str; 9] = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR"];

pub struct DnsAnswer {
    pub timestamp: String,
    pub query: String,
    pub rtype: String,
    pub server: String,
    pub records: Vec<String>,
    pub duration_ms: f64,
    pub error: Option<String>,
    /// The server did not answer in time (TIMEOUT in the monitoring CSV).
    pub timed_out: bool,
}

pub enum DnsEvent {
    /// The name servers the "system" resolver of this run queries.
    SystemServers(Vec<IpAddr>),
    Answer(DnsAnswer),
    Done,
}

/// A blocking DNS resolver. hickory 0.26 is async only: each resolver owns
/// a small runtime that runs its queries to completion, so the rest of the
/// app stays blocking.
pub(crate) struct Resolver {
    runtime: tokio::runtime::Runtime,
    inner: hickory_resolver::TokioResolver,
}

impl Resolver {
    pub(crate) fn new(config: ResolverConfig, mut opts: ResolverOpts) -> Result<Self, String> {
        // By default hickory binds a random UDP port of its own choosing, and
        // Windows asks whether to let a program through the firewall the
        // first time it does that. With the port left to the OS it never
        // asks: only the Speedtest server mode, which listens, needs that.
        opts.os_port_selection = true;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let inner = {
            let _in_runtime = runtime.enter();
            hickory_resolver::Resolver::builder_with_config(config, TokioRuntimeProvider::default())
                .with_options(opts)
                .build()
                .map_err(|e| e.to_string())?
        };
        Ok(Resolver { runtime, inner })
    }

    pub(crate) fn lookup(&self, name: &str, rtype: RecordType) -> Result<Vec<String>, NetError> {
        let answer = self.runtime.block_on(self.inner.lookup(name, rtype))?;
        Ok(answer
            .answers()
            .iter()
            .map(|r| r.data.to_string())
            .collect())
    }

    pub(crate) fn reverse_lookup(&self, ip: IpAddr) -> Result<Vec<String>, NetError> {
        let answer = self.runtime.block_on(self.inner.reverse_lookup(ip))?;
        Ok(answer
            .answers()
            .iter()
            .map(|r| r.data.to_string())
            .collect())
    }

    pub(crate) fn lookup_ip(&self, name: &str) -> Result<Vec<IpAddr>, NetError> {
        Ok(self
            .runtime
            .block_on(self.inner.lookup_ip(name))?
            .iter()
            .collect())
    }
}

/// The name exists but has no record of the asked type, or does not exist.
pub(crate) fn is_no_records(e: &NetError) -> bool {
    matches!(e, NetError::Dns(DnsError::NoRecordsFound(_)))
}

/// What to resolve, and with which servers.
pub struct DnsParams {
    pub targets: Vec<String>,
    pub rtype: String,
    pub use_system: bool,
    pub custom: Vec<IpAddr>,
    pub source: util::SourceConfig,
    /// Monitoring: run the same queries again at this interval until
    /// stopped, logging every answer to a CSV.
    pub repeat: Option<Duration>,
}

pub struct DnsSession {
    pub log_file: PathBuf,
    stop: Arc<AtomicBool>,
}

impl DnsSession {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

const CSV_HEADER: &str = "timestamp;server;type;query;status;rtt_ms;answer";

/// One line of the monitoring CSV (see `CSV_HEADER`).
pub(crate) fn csv_line(timestamp: &str, a: &DnsAnswer) -> String {
    let status = match &a.error {
        None => "OK".to_string(),
        Some(_) if a.timed_out => "TIMEOUT".to_string(),
        Some(e) => format!("ERROR: {}", e.replace(';', ",")),
    };
    format!(
        "{timestamp};{};{};{};{status};{:.3};{}",
        a.server,
        a.rtype,
        a.query,
        a.duration_ms,
        a.records.join(", ").replace(';', ",")
    )
}

/// Where answers go: the text log of a one-shot run, or the monitoring CSV.
struct DnsLog {
    file: File,
    csv: bool,
}

impl DnsLog {
    fn write(&mut self, a: &DnsAnswer) {
        if self.csv {
            let _ = writeln!(self.file, "{}", csv_line(&util::now_log_str(), a));
            let _ = self.file.flush();
        } else {
            log_answer(&mut self.file, a);
        }
    }
}

/// Runs every query (target × server) in a background thread; one log file
/// per run in logs/dns/. Returns the log file path.
pub fn start(params: DnsParams, log_dir: &str, tx: Sender<Event>) -> Result<DnsSession, String> {
    let DnsParams {
        targets,
        rtype,
        use_system,
        custom,
        source,
        repeat,
    } = params;
    if targets.is_empty() {
        return Err("Enter at least one name or IP to resolve.".to_string());
    }
    if !use_system && custom.is_empty() {
        return Err("Enable system DNS or provide at least one custom server.".to_string());
    }
    let record_type = RecordType::from_str(rtype.trim())
        .map_err(|_| format!("unsupported record type: {rtype}"))?;
    let dir = util::ensure_log_dir(log_dir, "dns")
        .map_err(|e| format!("failed to create log directory: {e}"))?;
    let csv = repeat.is_some();
    let path = if csv {
        dir.join(format!("dnsmon_{}.csv", util::now_file_str()))
    } else {
        dir.join(format!("dns_{}.log", util::now_file_str()))
    };
    let mut file = File::create(&path)
        .map_err(|e| format!("failed to create log file {}: {e}", path.display()))?;
    if csv {
        let _ = writeln!(file, "{CSV_HEADER}");
    }
    let mut file = DnsLog { file, csv };
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();

    std::thread::spawn(move || {
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(3);
        opts.attempts = 1;
        if csv {
            // Monitoring watches the servers: an answer from the cache
            // would hide a server that stopped answering.
            opts.cache_size = 0;
        }

        let mut servers: Vec<(String, Resolver)> = Vec::new();
        if use_system {
            match system_resolver(&opts) {
                Ok((resolver, ips)) => {
                    let list: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
                    if !csv {
                        let _ = writeln!(
                            file.file,
                            "[{}] system DNS servers: {}",
                            util::now_log_str(),
                            list.join(", ")
                        );
                    }
                    let _ = tx.send(Event::Dns(DnsEvent::SystemServers(ips)));
                    servers.push(("system".to_string(), resolver));
                }
                Err(e) => setup_error(
                    &mut file,
                    &tx,
                    &rtype,
                    "system",
                    format!("cannot read system DNS configuration: {e}"),
                ),
            }
        }
        for ip in custom {
            // The source (custom IP or interface address) only applies to
            // custom servers; the system resolver keeps its own routing.
            let bind_addr = match source.bind_ip_for(&ip) {
                Ok(bind) => bind.map(|b| SocketAddr::new(b, 0)),
                Err(e) => {
                    setup_error(&mut file, &tx, &rtype, &ip.to_string(), e);
                    continue;
                }
            };
            let mut ns = NameServerConfig::udp_and_tcp(ip);
            for conn in &mut ns.connections {
                conn.bind_addr = bind_addr;
            }
            let config = ResolverConfig::from_parts(None, Vec::new(), vec![ns]);
            match Resolver::new(config, opts.clone()) {
                Ok(r) => servers.push((ip.to_string(), r)),
                Err(e) => setup_error(&mut file, &tx, &rtype, &ip.to_string(), e.to_string()),
            }
        }

        'rounds: loop {
            let round = Instant::now();
            for target in &targets {
                for (label, resolver) in &servers {
                    if stopped.load(Ordering::SeqCst) {
                        break 'rounds;
                    }
                    let started = Instant::now();
                    // An IP as input means a reverse (PTR) lookup, whatever the
                    // selected record type.
                    let (effective_type, result) = match target.parse::<IpAddr>() {
                        Ok(ip) => ("PTR".to_string(), resolver.reverse_lookup(ip)),
                        Err(_) => (rtype.clone(), resolver.lookup(target.as_str(), record_type)),
                    };
                    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
                    let answer = match result {
                        Ok(records) => DnsAnswer {
                            timestamp: util::now_str(),
                            query: target.clone(),
                            rtype: effective_type,
                            server: label.clone(),
                            records,
                            duration_ms,
                            error: None,
                            timed_out: false,
                        },
                        Err(e) => DnsAnswer {
                            timestamp: util::now_str(),
                            query: target.clone(),
                            rtype: effective_type,
                            server: label.clone(),
                            records: Vec::new(),
                            duration_ms,
                            timed_out: matches!(e, NetError::Timeout),
                            error: Some(e.to_string()),
                        },
                    };
                    file.write(&answer);
                    let _ = tx.send(Event::Dns(DnsEvent::Answer(answer)));
                }
            }
            let Some(every) = repeat else { break };
            // Short naps, so that Stop is quick.
            while round.elapsed() < every {
                if stopped.load(Ordering::SeqCst) {
                    break 'rounds;
                }
                std::thread::sleep(
                    Duration::from_millis(100).min(every.saturating_sub(round.elapsed())),
                );
            }
        }
        let _ = tx.send(Event::Dns(DnsEvent::Done));
    });

    Ok(DnsSession {
        log_file: path,
        stop,
    })
}

/// The resolver of the "system DNS" mode, and the servers it queries.
///
/// Built from the system configuration (search domains, rotation) but with
/// our own server list: on Windows, hickory's `from_system_conf` takes the
/// DNS servers of *every* adapter, disconnected ones included, and Windows
/// gives those the placeholder servers fec0:0:0:ffff::1-3. They never
/// answer, so each one a query tried cost a 5 s timeout (5, 10, 15 s
/// "system" lookups).
pub(crate) fn system_resolver(opts: &ResolverOpts) -> Result<(Resolver, Vec<IpAddr>), String> {
    let (config, system_opts) =
        hickory_resolver::system_conf::read_system_conf().map_err(|e| e.to_string())?;
    let ips = system_name_servers(&config);
    if ips.is_empty() {
        return Err("no DNS server configured on an active interface".to_string());
    }
    let servers = ips
        .iter()
        .map(|ip| NameServerConfig::udp_and_tcp(*ip))
        .collect();
    let config =
        ResolverConfig::from_parts(config.domain().cloned(), config.search().to_vec(), servers);
    let mut opts = opts.clone();
    opts.server_ordering_strategy = system_opts.server_ordering_strategy;
    opts.ndots = system_opts.ndots;
    let resolver = Resolver::new(config, opts)?;
    Ok((resolver, ips))
}

/// Windows: the DNS servers of the interfaces that are up (not loopback),
/// in interface order, without duplicates.
#[cfg(windows)]
fn system_name_servers(_config: &ResolverConfig) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for itf in netdev::get_interfaces() {
        if !itf.is_up() || itf.is_loopback() {
            continue;
        }
        for ip in &itf.dns_servers {
            if is_real_dns_server(ip) && !ips.contains(ip) {
                ips.push(*ip);
            }
        }
    }
    ips
}

/// Unix: the servers of resolv.conf, as read by hickory.
#[cfg(not(windows))]
fn system_name_servers(config: &ResolverConfig) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for ns in config.name_servers() {
        let ip = ns.ip;
        if is_real_dns_server(&ip) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// Rejects the addresses that are never a working DNS server: unspecified,
/// and the fec0:0:0:ffff::/48 placeholders (deprecated site-local) that
/// Windows lists on adapters without DNS configuration.
pub(crate) fn is_real_dns_server(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_unspecified() && v6.segments()[..4] != [0xfec0, 0, 0, 0xffff],
    }
}

/// Logs and reports a resolver that could not be set up for `server`.
fn setup_error(file: &mut DnsLog, tx: &Sender<Event>, rtype: &str, server: &str, error: String) {
    let answer = DnsAnswer {
        timestamp: util::now_str(),
        query: "(resolver setup)".to_string(),
        rtype: rtype.to_string(),
        server: server.to_string(),
        records: Vec::new(),
        duration_ms: 0.0,
        error: Some(error),
        timed_out: false,
    };
    file.write(&answer);
    let _ = tx.send(Event::Dns(DnsEvent::Answer(answer)));
}

fn log_answer(file: &mut File, a: &DnsAnswer) {
    let outcome = match &a.error {
        Some(e) => format!("ERROR: {e}"),
        None => a.records.join(", "),
    };
    let _ = writeln!(
        file,
        "[{}] server={} type={} query={} ({:.1} ms) -> {outcome}",
        util::now_log_str(),
        a.server,
        a.rtype,
        a.query,
        a.duration_ms
    );
    let _ = file.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cargo test -- --ignored live_dns_monitoring --nocapture`
    #[test]
    #[ignore = "needs network access"]
    fn live_dns_monitoring_logs_and_stops_quickly() {
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = std::env::temp_dir().join(format!("rt_live_dnsmon_{}", std::process::id()));
        let params = DnsParams {
            targets: vec!["google.fr".into()],
            rtype: "A".into(),
            use_system: false,
            custom: vec!["8.8.8.8".parse().unwrap()],
            source: util::SourceConfig::default(),
            repeat: Some(Duration::from_secs(1)),
        };
        let session = start(params, dir.to_str().unwrap(), tx).unwrap();
        std::thread::sleep(Duration::from_millis(3500));
        let asked = Instant::now();
        session.stop();
        while !matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Event::Dns(DnsEvent::Done))
        ) {}
        let stop_took = asked.elapsed();
        let text = std::fs::read_to_string(&session.log_file).unwrap();
        eprintln!("{text}stop took {stop_took:?}");
        let _ = std::fs::remove_dir_all(&dir);
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(CSV_HEADER));
        let rows: Vec<&str> = lines.collect();
        assert!((3..=5).contains(&rows.len()), "{} rows", rows.len());
        assert!(rows.iter().all(|r| r.contains(";8.8.8.8;A;google.fr;OK;")));
        // Every round must ask the server, not the resolver's cache.
        let rtt = |r: &&str| r.split(';').nth(5).unwrap().parse::<f64>().unwrap();
        assert!(rows.iter().all(|r| rtt(r) >= 1.0), "answered from cache");
        assert!(stop_took < Duration::from_secs(1));
    }

    #[test]
    fn monitoring_csv_lines() {
        let ok = DnsAnswer {
            timestamp: String::new(),
            query: "google.fr".into(),
            rtype: "A".into(),
            server: "8.8.8.8".into(),
            records: vec!["1.2.3.4".into(), "v=spf1; a".into()],
            duration_ms: 17.66,
            error: None,
            timed_out: false,
        };
        assert_eq!(
            csv_line("T", &ok),
            "T;8.8.8.8;A;google.fr;OK;17.660;1.2.3.4, v=spf1, a"
        );
        let timeout = DnsAnswer {
            error: Some("request timed out".into()),
            timed_out: true,
            records: vec![],
            ..ok
        };
        assert_eq!(
            csv_line("T", &timeout),
            "T;8.8.8.8;A;google.fr;TIMEOUT;17.660;"
        );
        let nx = DnsAnswer {
            error: Some("no record found; NXDomain".into()),
            timed_out: false,
            ..timeout
        };
        assert_eq!(
            csv_line("T", &nx),
            "T;8.8.8.8;A;google.fr;ERROR: no record found, NXDomain;17.660;"
        );
    }

    #[test]
    fn windows_placeholder_dns_servers_are_rejected() {
        for dead in ["fec0:0:0:ffff::1", "fec0:0:0:ffff::3", "0.0.0.0", "::"] {
            assert!(!is_real_dns_server(&dead.parse().unwrap()), "{dead}");
        }
        for real in [
            "192.168.1.254",
            "1.1.1.1",
            "fd0f:ee:b0::1",
            "2001:4860:4860::8888",
        ] {
            assert!(is_real_dns_server(&real.parse().unwrap()), "{real}");
        }
    }

    /// The system resolver must answer without the 5 s timeouts of dead
    /// servers. Needs network access: `cargo test -- --ignored live_system_dns`.
    #[test]
    #[ignore = "needs network access"]
    fn live_system_dns_answers_quickly() {
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(3);
        opts.attempts = 1;
        let (resolver, ips) = system_resolver(&opts).expect("system resolver");
        eprintln!("system DNS servers: {ips:?}");
        for name in ["google.fr", "cloudflare.com", "github.com", "rust-lang.org"] {
            let started = Instant::now();
            let answer = resolver.lookup(name, RecordType::A);
            let took = started.elapsed();
            eprintln!("{name}: {took:?} {answer:?}");
            assert!(answer.is_ok(), "{name}: {answer:?}");
            assert!(took < Duration::from_secs(2), "{name} took {took:?}");
        }
    }
}
