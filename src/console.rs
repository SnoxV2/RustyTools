//! Console: every log (this PC's and imported zips) on one UTC timeline.
//! No UI here: `app/console_tab.rs` draws it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::logzip::StationInfo;

mod incidents;
mod parse;

pub use incidents::{incidents, lanes, Incident, Lane, Problem, Scope, Thresholds};
pub use parse::Fallback;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tool {
    Ping,
    Trace,
    TraceDiscovery,
    Dns,
    DnsMonitor,
    Arp,
    Mtu,
    Packet,
    NetConfig,
    Speedtest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ping, traceroute hop or DNS monitoring answer.
    Ok {
        rtt_us: u32,
    },
    /// Ping or traceroute TIMEOUT / ERROR.
    Lost,
    TooBig,
    DnsFail,
    /// A line of a text log.
    Text,
}

/// One line of a log, kept small: a week of pings is millions of them.
#[derive(Clone, Debug)]
pub struct LogEvent {
    /// UTC, milliseconds since the epoch.
    pub at_ms: i64,
    /// Index in `Store::stations`.
    pub station: u16,
    pub tool: Tool,
    /// Interned: ping or traceroute target, DNS server; "" for text logs.
    pub target: u32,
    /// Traceroute only.
    pub hop: Option<u8>,
    /// Traceroute: this hop is the target itself.
    pub is_destination: bool,
    pub kind: Kind,
    /// An old timestamp without UTC offset.
    pub approx_time: bool,
    /// Interned message: text log line, error, DNS answer, hop address.
    pub text: Option<u32>,
    /// The UTC offset the line was written with, in minutes (the station's
    /// for an old line without one).
    pub offset_min: i16,
    /// The log file it comes from: one measuring session.
    pub session: u32,
}

/// (station, target or DNS server, is DNS, session)
pub(crate) type CoverageKey = (u16, u32, bool, u32);

#[derive(Default)]
pub(crate) struct Coverage {
    /// Runs of samples, split where they stop for long.
    pub runs: Vec<(i64, i64)>,
    /// The target answered at least once in this session.
    pub answered: bool,
}

pub struct Station {
    /// As shown: `info.id` gets " (2)" when another PC has the same ID.
    pub info: StationInfo,
    /// This PC (its old logs are read in its own time zone).
    pub local: bool,
    /// The station ID it was exported with (to remove its imported zips).
    pub source_id: String,
}

#[derive(Default)]
pub struct Store {
    pub stations: Vec<Station>,
    /// Sorted by `at_ms`.
    pub events: Vec<LogEvent>,
    names: Vec<String>,
    ids: HashMap<String, u32>,
    /// When each station watched each target (`false`) or DNS server
    /// (`true`), per session (log file).
    pub(crate) coverage: HashMap<CoverageKey, Coverage>,
    /// Per station: some of its times are approximate (no UTC offset).
    pub approx: Vec<bool>,
    /// Files read so far: the next file's session number.
    sessions: u32,
}

impl Store {
    pub fn name(&self, id: u32) -> &str {
        &self.names[id as usize]
    }

    /// Same text, same id, across stations: a target is matched by name.
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.ids.get(s) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(s.to_string());
        self.ids.insert(s.to_string(), id);
        id
    }

    fn push_text(&mut self, mut e: LogEvent, text: &str) {
        e.text = Some(self.intern(text));
        self.events.push(e);
    }

    /// Adds a station and its files: (subfolder, file name, content).
    pub fn add_files(
        &mut self,
        station: Station,
        files: impl Iterator<Item = (String, String, String)>,
    ) {
        let fallback = if station.local {
            Fallback::Local
        } else {
            // A station that wrote no offset is read as UTC.
            Fallback::Offset(
                station
                    .info
                    .utc_offset
                    .parse()
                    .unwrap_or(chrono::FixedOffset::east_opt(0).unwrap()),
            )
        };
        let index = self.stations.len() as u16;
        self.stations.push(station);
        self.add_files_to(index, &fallback, files);
    }

    fn add_files_to(
        &mut self,
        index: u16,
        fallback: &Fallback,
        files: impl Iterator<Item = (String, String, String)>,
    ) {
        for (_sub, name, content) in files {
            parse::parse_file(self, index, &name, &content, fallback);
        }
        // Stable: lines of one file at the same millisecond keep their order.
        self.events.sort_by_key(|e| e.at_ms);
        self.coverage = self.compute_coverage();
        self.approx = vec![false; self.stations.len()];
        for e in self.events.iter().filter(|e| e.approx_time) {
            self.approx[usize::from(e.station)] = true;
        }
    }

    /// A target stops being watched when its samples stop for more than a
    /// minute, or 10 times their usual spacing.
    fn compute_coverage(&self) -> HashMap<CoverageKey, Coverage> {
        let mut out: HashMap<CoverageKey, Coverage> = HashMap::new();
        let mut last: HashMap<CoverageKey, (i64, i64)> = HashMap::new();
        for e in &self.events {
            let dns = e.tool == Tool::DnsMonitor;
            if !dns && !incidents::is_target_sample(e) {
                continue;
            }
            let key = (e.station, e.target, dns, e.session);
            let cov = out.entry(key).or_default();
            cov.answered |= matches!(e.kind, Kind::Ok { .. });
            match last.get(&key) {
                Some(&(at, gap)) if e.at_ms - at <= (10 * gap).max(60_000) => {
                    if let Some(run) = cov.runs.last_mut() {
                        run.1 = e.at_ms;
                    }
                    last.insert(key, (e.at_ms, e.at_ms - at));
                }
                _ => {
                    cov.runs.push((e.at_ms, e.at_ms));
                    last.insert(key, (e.at_ms, 0));
                }
            }
        }
        out
    }

    /// This PC's logs. A missing folder is an empty store, not an error.
    pub fn load_local(log_dir: &str, station: StationInfo) -> Store {
        let files = crate::util::log_files(log_dir)
            .into_iter()
            .filter_map(|(sub, path)| {
                let bytes = std::fs::read(&path).ok()?;
                let name = path.file_name()?.to_string_lossy().into_owned();
                Some((
                    sub.to_string(),
                    name,
                    String::from_utf8_lossy(&bytes).into_owned(),
                ))
            });
        let mut store = Store::default();
        store.add_files(
            Station {
                source_id: station.id.clone(),
                info: station,
                local: true,
            },
            files,
        );
        store
    }
}

/// What the loading thread sends back to the Console tab.
pub enum LoadEvent {
    /// The store, and the imported zips that could not be read.
    Loaded(Box<Store>, Vec<String>),
    /// The station of a zip just copied to the imports folder.
    Imported(Result<String, String>),
}

/// A time range, in UTC milliseconds, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    pub from_ms: i64,
    pub to_ms: i64,
}

/// The last `span` of the logs: counted back from the last event, not from
/// now, so that yesterday's zip still shows its last hour.
pub fn preset(last_event_ms: i64, span: Duration) -> Period {
    Period {
        from_ms: last_event_ms - span.as_millis() as i64,
        to_ms: last_event_ms,
    }
}

pub fn around(at_ms: i64, margin: Duration) -> Period {
    let m = margin.as_millis() as i64;
    Period {
        from_ms: at_ms - m,
        to_ms: at_ms + m,
    }
}

type FileNames = std::collections::HashSet<(String, String)>;

/// This PC's logs plus every imported zip, in one store. An imported
/// station whose name is taken gets " (2)", " (3)"...
pub fn build(
    log_dir: &str,
    local: StationInfo,
    imports: &[Arc<crate::logzip::ImportedZip>],
    include_local: bool,
) -> Store {
    // The same station ID and hostname is the same PC: a later export of it
    // adds only its new files, and this PC's own export adds nothing.
    let same_pc = |a: &StationInfo, b: &StationInfo| a.id == b.id && a.hostname == b.hostname;
    // This PC is often only the analysis desk, not part of the test.
    let mut store = if include_local {
        Store::load_local(log_dir, local.clone())
    } else {
        Store::default()
    };
    // Each imported PC: its station, its index, the files already added.
    let mut seen: Vec<(StationInfo, u16, FileNames)> = Vec::new();
    for zip in imports {
        if same_pc(&zip.station, &local) {
            continue;
        }
        if let Some((info, index, files)) = seen
            .iter_mut()
            .find(|(info, ..)| same_pc(info, &zip.station))
        {
            let fallback = Fallback::Offset(
                info.utc_offset
                    .parse()
                    .unwrap_or(chrono::FixedOffset::east_opt(0).unwrap()),
            );
            let new: Vec<_> = zip
                .files
                .iter()
                .filter(|(s, n, _)| files.insert((s.clone(), n.clone())))
                .cloned()
                .collect();
            store.add_files_to(*index, &fallback, new.into_iter());
            continue;
        }
        let mut info = zip.station.clone();
        let taken = |id: &str| store.stations.iter().any(|s| s.info.id == id);
        if taken(&info.id) {
            let base = info.id.clone();
            info.id = (2..)
                .map(|n| format!("{base} ({n})"))
                .find(|id| !taken(id))
                .unwrap_or(base);
        }
        let names = zip
            .files
            .iter()
            .map(|(s, n, _)| (s.clone(), n.clone()))
            .collect();
        seen.push((zip.station.clone(), store.stations.len() as u16, names));
        let station = Station {
            info,
            local: false,
            source_id: zip.station.id.clone(),
        };
        store.add_files(station, zip.files.iter().cloned());
    }
    store
}

#[cfg(test)]
mod tests {
    use super::parse::tests::utc_ms;
    use super::*;

    fn station(id: &str, offset: &str, local: bool) -> Station {
        Station {
            info: crate::logzip::StationInfo {
                id: id.into(),
                hostname: id.into(),
                os: "windows".into(),
                utc_offset: offset.into(),
                version: "1.6.0".into(),
                exported_utc: String::new(),
            },
            local,
            source_id: id.into(),
        }
    }

    /// testdata/console: every incident the demo zips are meant to show.
    #[test]
    fn demo_zips_show_one_incident_of_each_kind() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/console");
        let mut zips: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "zip"))
            .map(|p| Arc::new(crate::logzip::read_zip(&p).unwrap()))
            .collect();
        zips.sort_by(|a, b| a.station.id.cmp(&b.station.id));
        let me = station("ANALYST", "+01:00", true).info;
        let store = build("", me, &zips, false);
        let visible = vec![true; store.stations.len()];
        let mut found = incidents(&store, &visible, i64::MIN, i64::MAX, &Thresholds::default());
        found.sort_by_key(|i| i.start_ms);
        let headlines: Vec<&str> = found.iter().map(|i| i.headline.as_str()).collect();
        assert_eq!(
            headlines,
            [
                "Never answered",
                "Network shared by WS-01, WS-02 · from hop 1",
                "Upstream of SRV-DC-01, WS-01, WS-02 · from hop 1",
                "WS-01's connection (first hop down)",
                "Past hop 1 from WS-02",
                "SRV-DC-01's connection",
                "Path from WS-01, WS-02 to 1.1.1.1 · from hop 3",
                "8.8.8.8 or its network",
                "Path from WS-02 to srv-dc-01",
                "prn-acct-01 or the path to it",
                "DNS server 10.10.0.10",
                "DNS resolution",
                "Path from WS-01 to 8.8.8.8",
                "Path from WS-02 to 1.1.1.1",
                "Path from WS-02 to 8.8.8.8",
                "Path from WS-02 to 8.8.8.8",
            ]
        );
        assert_eq!(found[12].problem, Problem::Latency);
    }

    fn file(sub: &str, name: &str, content: &str) -> (String, String, String) {
        (sub.into(), name.into(), content.into())
    }

    #[test]
    fn two_stations_in_different_zones_line_up() {
        let mut store = Store::default();
        let ping = |t: &str| {
            format!("timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n{t};8.8.8.8;8.8.8.8;1;TIMEOUT;;\n")
        };
        store.add_files(
            station("A", "+01:00", false),
            [file(
                "ping",
                "ping_a.csv",
                &ping("2026-12-06 15:30:04.000 +01:00"),
            )]
            .into_iter(),
        );
        store.add_files(
            station("B", "-05:00", false),
            [file(
                "ping",
                "ping_b.csv",
                &ping("2026-12-06 09:30:04.000 -05:00"),
            )]
            .into_iter(),
        );
        assert_eq!(store.events.len(), 2);
        assert_eq!(store.events[0].at_ms, store.events[1].at_ms);
        assert_eq!(store.events[0].at_ms, utc_ms(2026, 12, 6, 14, 30, 4, 0));
        assert_eq!(
            store.events[0].target, store.events[1].target,
            "same target, same id"
        );
        // Old logs use the offset the station exported with.
        store.add_files(
            station("C", "-05:00", false),
            [file("ping", "ping_c.csv", &ping("2026-12-06 09:30:05.000"))].into_iter(),
        );
        let c = store.events.last().unwrap();
        assert_eq!(
            (c.at_ms, c.approx_time),
            (utc_ms(2026, 12, 6, 14, 30, 5, 0), true)
        );
    }

    #[test]
    fn a_cut_line_is_skipped_not_the_file() {
        let mut store = Store::default();
        let csv = "timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n\
            2026-12-06 15:30:01.000 +01:00;8.8.8.8;8.8.8.8;1;OK;12.000;\n\
            2026-12-06 15:30:02.000 +01:00;8.8.8.8;8.8.8.8;2;OK;12.500;0.500\n\
            2026-12-06 15:3\n\
            2026-12-06 15:30:03.000 +01:00;8.8.8.8;8.8.8.8;3;OK;1\u{FFFD}.0;\n\
            2026-12-06 15:30:04.000 +01:00;8.8.8.8;8.8.8.8;4;TIMEOUT;;\n";
        store.add_files(
            station("A", "+01:00", true),
            [file("ping", "ping_a.csv", csv)].into_iter(),
        );
        assert_eq!(store.events.len(), 3);
    }

    #[test]
    fn every_format_is_read() {
        let mut store = Store::default();
        let t = |s: u32| format!("2026-12-06 15:30:{s:02}.000 +01:00");
        let files = [
            file("ping", "ping_a.csv", &format!(
                "timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n\
                 {};1.1.1.1;1.1.1.1;1;OK;10.500;\n{};1.1.1.1;1.1.1.1;2;TIMEOUT;;\n\
                 {};1.1.1.1;1.1.1.1;3;TOO_BIG;;\n{};1.1.1.1;1.1.1.1;4;ERROR: no route;;\n",
                t(1), t(2), t(3), t(4))),
            file("traceroute", "mtr_a.csv", &format!(
                "timestamp;target;hop;ip;seq;status;rtt_ms\n\
                 {};8.8.8.8;1;192.168.1.254;1;OK;2.000\n{};8.8.8.8;3;8.8.8.8;1;TIMEOUT;\n",
                t(5), t(6))),
            file("dns", "dnsmon_a.csv", &format!(
                "timestamp;server;type;query;status;rtt_ms;answer\n\
                 {};8.8.8.8;A;google.fr;OK;17.000;1.2.3.4\n{};8.8.8.8;A;google.fr;TIMEOUT;3000.000;\n\
                 {};192.168.1.254;A;google.fr;ERROR: refused;1.000;\n",
                t(7), t(8), t(9))),
            file("dns", "dns_a.log", &format!(
                "[{}] server=system type=A query=google.fr (11.6 ms) -> 1.2.3.4\nsecond line\n",
                t(10))),
            file("traceroute", "discovery_a.log", &format!("[{}] --- path discovery ---\n", t(11))),
        ];
        store.add_files(station("A", "+01:00", true), files.into_iter());
        let got: Vec<(Tool, Kind, Option<u8>, bool)> = store
            .events
            .iter()
            .map(|e| (e.tool, e.kind, e.hop, e.is_destination))
            .collect();
        use Kind::*;
        assert_eq!(
            got,
            vec![
                (Tool::Ping, Ok { rtt_us: 10_500 }, None, false),
                (Tool::Ping, Lost, None, false),
                (Tool::Ping, TooBig, None, false),
                (Tool::Ping, Lost, None, false),
                (Tool::Trace, Ok { rtt_us: 2_000 }, Some(1), false),
                (Tool::Trace, Lost, Some(3), true),
                (Tool::DnsMonitor, Ok { rtt_us: 17_000 }, None, false),
                (Tool::DnsMonitor, DnsFail, None, false),
                (Tool::DnsMonitor, DnsFail, None, false),
                (Tool::Dns, Text, None, false),
                (Tool::TraceDiscovery, Text, None, false),
            ]
        );
        assert!(store.events.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
        let dns_text = store.events[9]
            .text
            .map(|id| store.name(id).to_string())
            .unwrap();
        assert!(dns_text.ends_with("1.2.3.4\nsecond line"), "{dns_text}");
        assert_eq!(store.name(store.events[7].target), "8.8.8.8");
    }

    /// `cargo test --release -- --ignored real_local_logs --nocapture`
    #[test]
    #[ignore = "reads this PC's logs"]
    fn real_local_logs() {
        let cfg = crate::settings::AppConfig::load();
        let started = std::time::Instant::now();
        let store = Store::load_local(&cfg.log_dir, crate::logzip::StationInfo::this_pc(&cfg));
        let took = started.elapsed();
        let approx = store.events.iter().filter(|e| e.approx_time).count();
        eprintln!(
            "{} events ({approx} approximate) from {} in {took:?}, {:?} per 100k",
            store.events.len(),
            cfg.log_dir,
            took * 100_000 / store.events.len().max(1) as u32
        );
    }

    /// `cargo test --release -- --ignored parse_speed --nocapture`
    #[test]
    #[ignore = "timing"]
    fn parse_speed() {
        for (label, offset, local) in [
            ("with offset", " +01:00", true),
            ("old local", "", true),
            ("old imported", "", false),
        ] {
            let mut csv = String::from(
                "timestamp;target;ip;seq;status;rtt_ms;jitter_ms
",
            );
            for i in 0..100_000 {
                csv.push_str(&format!(
                    "2026-12-06 {:02}:{:02}:{:02}.000{offset};8.8.8.8;8.8.8.8;{i};OK;12.000;0.100
",
                    i / 3600 % 24,
                    i / 60 % 60,
                    i % 60
                ));
            }
            let started = std::time::Instant::now();
            let mut store = Store::default();
            store.add_files(
                station("A", "+01:00", local),
                [file("ping", "ping_a.csv", &csv)].into_iter(),
            );
            eprintln!(
                "{label}: {} events in {:?}",
                store.events.len(),
                started.elapsed()
            );
        }
    }

    #[test]
    fn presets_count_back_from_the_last_event() {
        assert_eq!(
            preset(10_000_000, Duration::from_secs(3600)),
            Period {
                from_ms: 10_000_000 - 3_600_000,
                to_ms: 10_000_000
            }
        );
    }

    #[test]
    fn around_is_symmetric() {
        assert_eq!(
            around(1_000_000, Duration::from_secs(300)),
            Period {
                from_ms: 700_000,
                to_ms: 1_300_000
            }
        );
    }

    #[test]
    fn imported_stations_with_a_taken_name_get_a_number() {
        // Same station ID, other computers.
        let zip = |id: &str, hostname: &str| {
            let mut info = station(id, "+01:00", false).info;
            info.hostname = hostname.into();
            std::sync::Arc::new(crate::logzip::ImportedZip {
                station: info,
                files: vec![],
                digest: [0; 32],
            })
        };
        let store = build(
            "Z:/no/such/dir",
            station("Salon", "+01:00", true).info,
            &[
                zip("Salon", "PC-2"),
                zip("Bureau", "PC-3"),
                zip("Salon", "PC-4"),
            ],
            true,
        );
        let ids: Vec<&str> = store.stations.iter().map(|s| s.info.id.as_str()).collect();
        assert_eq!(ids, ["Salon", "Salon (2)", "Bureau", "Salon (3)"]);
        assert!(store.stations[0].local && !store.stations[1].local);
    }

    #[test]
    fn the_same_pc_imported_twice_is_one_station() {
        let ping = "timestamp;target;ip;seq;status;rtt_ms;jitter_ms
2026-12-06 15:30:04.000 +01:00;8.8.8.8;8.8.8.8;1;OK;1.000;
";
        let zip = |files: Vec<(String, String, String)>| {
            std::sync::Arc::new(crate::logzip::ImportedZip {
                station: station("Bureau", "+01:00", false).info,
                files,
                digest: [0; 32],
            })
        };
        let monday = zip(vec![file("ping", "ping_a.csv", ping)]);
        let friday = zip(vec![
            file("ping", "ping_a.csv", ping),
            file("ping", "ping_b.csv", ping),
        ]);
        let store = build(
            "Z:/no/such/dir",
            station("Salon", "+01:00", true).info,
            &[monday, friday],
            true,
        );
        let ids: Vec<&str> = store.stations.iter().map(|s| s.info.id.as_str()).collect();
        assert_eq!(ids, ["Salon", "Bureau"]);
        assert_eq!(store.events.len(), 2, "ping_a.csv once, ping_b.csv once");

        // This PC's own export adds nothing.
        let own = std::sync::Arc::new(crate::logzip::ImportedZip {
            station: station("Salon", "+01:00", false).info,
            files: vec![file("ping", "ping_a.csv", ping)],
            digest: [1; 32],
        });
        let store = build(
            "Z:/no/such/dir",
            station("Salon", "+01:00", true).info,
            &[own],
            true,
        );
        assert_eq!((store.stations.len(), store.events.len()), (1, 0));
    }

    #[test]
    fn each_line_keeps_its_own_utc_offset() {
        let mut store = Store::default();
        let csv = "timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n\
            2026-07-06 09:30:04.000 -04:00;8.8.8.8;8.8.8.8;1;OK;1.000;\n\
            2026-12-06 09:30:04.000 -05:00;8.8.8.8;8.8.8.8;2;OK;1.000;\n\
            2026-12-06 09:30:05.000;8.8.8.8;8.8.8.8;3;OK;1.000;\n";
        store.add_files(
            station("B", "-05:00", false),
            [file("ping", "ping_b.csv", csv)].into_iter(),
        );
        let offsets: Vec<i16> = store.events.iter().map(|e| e.offset_min).collect();
        assert_eq!(offsets, [-240, -300, -300]);
        assert_eq!(store.approx, [true]);
    }

    #[test]
    fn an_ipv6_target_is_matched_whatever_its_spelling() {
        let mut store = Store::default();
        let csv = "timestamp;target;hop;ip;seq;status;rtt_ms\n\
            2026-12-06 15:30:01.000 +01:00;2001:DB8::0001;1;fe80::1;1;OK;1.000\n\
            2026-12-06 15:30:01.000 +01:00;2001:DB8::0001;2;2001:db8::1;1;TIMEOUT;\n";
        store.add_files(
            station("A", "+01:00", true),
            [file("traceroute", "mtr_a.csv", csv)].into_iter(),
        );
        let dest: Vec<bool> = store.events.iter().map(|e| e.is_destination).collect();
        assert_eq!(dest, [false, true]);
    }

    #[test]
    fn this_pc_is_left_out_unless_asked() {
        let dir = std::env::temp_dir().join(format!("rt_console_local_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("ping")).unwrap();
        std::fs::write(
            dir.join("ping").join("ping_x.csv"),
            "timestamp;target;ip;seq;status;rtt_ms;jitter_ms
2026-12-06 15:30:04.000 +01:00;8.8.8.8;8.8.8.8;1;OK;1.000;
",
        )
        .unwrap();
        let client = std::sync::Arc::new(crate::logzip::ImportedZip {
            station: station("Client-1", "+01:00", false).info,
            files: vec![],
            digest: [0; 32],
        });
        let me = station("Salon", "+01:00", true).info;
        let log_dir = dir.to_str().unwrap();
        let without = build(log_dir, me.clone(), std::slice::from_ref(&client), false);
        let ids: Vec<&str> = without
            .stations
            .iter()
            .map(|s| s.info.id.as_str())
            .collect();
        assert_eq!((ids, without.events.len()), (vec!["Client-1"], 0));
        let with = build(log_dir, me, &[client], true);
        assert_eq!((with.stations.len(), with.events.len()), (2, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_log_folder_is_an_empty_store() {
        let store = Store::load_local("Z:/no/such/dir", station("A", "+01:00", true).info);
        assert!(store.events.is_empty());
        assert_eq!(store.stations.len(), 1);
    }
}
