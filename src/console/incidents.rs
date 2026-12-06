//! Incidents: problem events close in time, grouped, then classified by
//! how many targets and stations they hit.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::{Kind, LogEvent, Store, Tool};

pub struct Thresholds {
    /// Problems closer than this are one incident; also absorbs the clock
    /// difference between two PCs.
    pub window_ms: i64,
    /// A latency spike is above `spike_factor` x the median of the previous
    /// minute, and at least `spike_min_ms` above it.
    pub spike_factor: f64,
    pub spike_min_ms: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            window_ms: 2000,
            spike_factor: 3.0,
            spike_min_ms: 50.0,
        }
    }
}

/// Most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    Loss,
    Dns,
    Latency,
}

/// Most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    AllTargetsManyStations,
    AllTargetsOneStation,
    SameTargetManyStations,
    SomeTargetsOneStation,
}

#[derive(Clone, Debug)]
pub struct Incident {
    pub start_ms: i64,
    pub end_ms: i64,
    pub scope: Scope,
    /// The most severe problem in it.
    pub problem: Problem,
    pub stations: Vec<u16>,
    /// Ping and traceroute targets that lost or spiked.
    pub targets: Vec<u32>,
    pub dns_servers: Vec<u32>,
    /// (target, hop) where traceroute loss starts and carries on.
    pub origin_hop: Option<(u32, u8)>,
    pub explanation: String,
}

/// How far back a latency spike is compared.
const SPIKE_HISTORY_MS: i64 = 60_000;
const SPIKE_MIN_SAMPLES: usize = 5;

struct Hit {
    at_ms: i64,
    station: u16,
    target: u32,
    problem: Problem,
}

/// A ping, or the traceroute probe of the target itself.
pub fn is_target_sample(e: &LogEvent) -> bool {
    e.tool == Tool::Ping || (e.tool == Tool::Trace && e.is_destination)
}

/// Incidents in `[from_ms, to_ms]` of the stations marked `visible`, most
/// severe first.
pub fn incidents(
    store: &Store,
    visible: &[bool],
    from_ms: i64,
    to_ms: i64,
    t: &Thresholds,
) -> Vec<Incident> {
    let shown = |e: &LogEvent| {
        visible
            .get(usize::from(e.station))
            .copied()
            .unwrap_or(false)
    };
    let hits = problem_events(store, &shown, from_ms, to_ms, t);
    // When each station monitored each target and DNS server.
    let mut ranges: HashMap<(u16, u32, bool), (i64, i64)> = HashMap::new();
    for e in store.events.iter().filter(|e| shown(e)) {
        let dns = e.tool == Tool::DnsMonitor;
        if dns || is_target_sample(e) {
            let r = ranges
                .entry((e.station, e.target, dns))
                .or_insert((e.at_ms, e.at_ms));
            r.1 = e.at_ms;
        }
    }
    let mut out = Vec::new();
    let mut group: Vec<&Hit> = Vec::new();
    for hit in &hits {
        if group
            .last()
            .is_some_and(|last| hit.at_ms - last.at_ms > t.window_ms)
        {
            out.push(classify(store, &group, &ranges, t));
            group.clear();
        }
        group.push(hit);
    }
    if !group.is_empty() {
        out.push(classify(store, &group, &ranges, t));
    }
    out.sort_by_key(|i| {
        (
            i.scope,
            i.problem,
            std::cmp::Reverse(i.end_ms - i.start_ms),
            i.start_ms,
        )
    });
    out
}

/// Losses, DNS failures and latency spikes, in time order.
fn problem_events(
    store: &Store,
    shown: &dyn Fn(&LogEvent) -> bool,
    from_ms: i64,
    to_ms: i64,
    t: &Thresholds,
) -> Vec<Hit> {
    // Spikes compare with the minute before: start reading a minute early.
    let first = store
        .events
        .partition_point(|e| e.at_ms < from_ms.saturating_sub(SPIKE_HISTORY_MS));
    let mut history: HashMap<(u16, u32), VecDeque<(i64, u32)>> = HashMap::new();
    let mut hits = Vec::new();
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= to_ms)
    {
        if !shown(e) {
            continue;
        }
        let problem = match (e.kind, e.tool) {
            (Kind::Lost, _) if is_target_sample(e) => Some(Problem::Loss),
            (Kind::DnsFail, _) => Some(Problem::Dns),
            (Kind::Ok { rtt_us }, _) if is_target_sample(e) => {
                let past = history.entry((e.station, e.target)).or_default();
                while past
                    .front()
                    .is_some_and(|(at, _)| e.at_ms - at > SPIKE_HISTORY_MS)
                {
                    past.pop_front();
                }
                // shortcut: sorts a copy per sample, O(n·w log w), fine at 1 sample/s; use a two-heap median if loading gets slow.
                let spike = past.len() >= SPIKE_MIN_SAMPLES && {
                    let mut rtts: Vec<u32> = past.iter().map(|(_, r)| *r).collect();
                    rtts.sort_unstable();
                    let median = f64::from(rtts[rtts.len() / 2]) / 1000.0;
                    let rtt = f64::from(rtt_us) / 1000.0;
                    rtt > t.spike_factor * median && rtt - median >= t.spike_min_ms
                };
                past.push_back((e.at_ms, rtt_us));
                spike.then_some(Problem::Latency)
            }
            _ => None,
        };
        if let Some(problem) = problem.filter(|_| e.at_ms >= from_ms) {
            hits.push(Hit {
                at_ms: e.at_ms,
                station: e.station,
                target: e.target,
                problem,
            });
        }
    }
    hits
}

fn classify(
    store: &Store,
    group: &[&Hit],
    ranges: &HashMap<(u16, u32, bool), (i64, i64)>,
    t: &Thresholds,
) -> Incident {
    let start_ms = group[0].at_ms;
    let end_ms = group[group.len() - 1].at_ms;
    let problem = group
        .iter()
        .map(|h| h.problem)
        .min()
        .unwrap_or(Problem::Loss);
    // What each station lost: targets, and DNS servers apart.
    let mut targets: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
    let mut dns: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
    for h in group {
        let map = if h.problem == Problem::Dns {
            &mut dns
        } else {
            &mut targets
        };
        map.entry(h.station).or_default().insert(h.target);
    }
    let monitored = |station: u16, is_dns: bool| -> BTreeSet<u32> {
        ranges
            .iter()
            .filter(|((s, _, d), (first, last))| {
                *s == station && *d == is_dns && *first <= start_ms && *last >= start_ms
            })
            .map(|((_, target, _), _)| *target)
            .collect()
    };
    let all_targets: Vec<u16> = targets
        .iter()
        .filter(|(s, hit)| {
            let m = monitored(**s, false);
            m.len() >= 2 && m.is_subset(hit)
        })
        .map(|(s, _)| *s)
        .collect();
    let hit_from_many = |map: &BTreeMap<u16, BTreeSet<u32>>| {
        let mut count: HashMap<u32, usize> = HashMap::new();
        for set in map.values() {
            for t in set {
                *count.entry(*t).or_default() += 1;
            }
        }
        count.values().any(|n| *n >= 2)
    };
    let scope = match all_targets.len() {
        n if n >= 2 => Scope::AllTargetsManyStations,
        1 => Scope::AllTargetsOneStation,
        _ if hit_from_many(&targets) || hit_from_many(&dns) => Scope::SameTargetManyStations,
        _ => Scope::SomeTargetsOneStation,
    };
    let stations: Vec<u16> = targets
        .keys()
        .chain(dns.keys())
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_list: Vec<u32> = targets
        .values()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let dns_list: Vec<u32> = dns
        .values()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let origin_hop = target_list.iter().find_map(|target| {
        origin_hop(
            store,
            &stations,
            *target,
            start_ms - t.window_ms,
            end_ms + t.window_ms,
        )
    });

    let station_name = |s: u16| store.stations[usize::from(s)].info.id.as_str();
    let names = |ids: &[u32]| {
        ids.iter()
            .map(|id| store.name(*id))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut explanation = if target_list.is_empty() {
        // DNS only: every server of the station failed, or just some.
        let all_failed = dns
            .iter()
            .all(|(s, hit)| monitored(*s, true).is_subset(hit));
        if all_failed {
            let who: Vec<&str> = dns.keys().map(|s| station_name(*s)).collect();
            format!(
                "DNS fails while pings pass, on {}: name resolution problem",
                who.join(", ")
            )
        } else {
            format!("DNS server {} fails, others answer", names(&dns_list))
        }
    } else {
        match scope {
            Scope::AllTargetsManyStations => format!(
                "Shared outage on {} stations: box or provider",
                stations.len()
            ),
            Scope::AllTargetsOneStation => format!(
                "Problem on {}: Wi-Fi, cable or network card",
                station_name(all_targets[0])
            ),
            Scope::SameTargetManyStations => format!("Path to or server {}", names(&target_list)),
            Scope::SomeTargetsOneStation => format!(
                "Isolated: {} from {}",
                names(&target_list),
                station_name(stations[0])
            ),
        }
    };
    if !target_list.is_empty() && !dns_list.is_empty() {
        explanation.push_str(" — DNS failed too");
    }
    if let Some((_, hop)) = origin_hop {
        explanation.push_str(&format!(" — loss starts at hop {hop}"));
    }
    Incident {
        start_ms,
        end_ms,
        scope,
        problem,
        stations,
        targets: target_list,
        dns_servers: dns_list,
        origin_hop,
        explanation,
    }
}

/// The hop where traceroute loss toward `target` starts and carries on to
/// the destination, if it starts before the destination itself.
fn origin_hop(
    store: &Store,
    stations: &[u16],
    target: u32,
    from_ms: i64,
    to_ms: i64,
) -> Option<(u32, u8)> {
    let first = store.events.partition_point(|e| e.at_ms < from_ms);
    let mut per_hop: BTreeMap<u8, (u32, u32)> = BTreeMap::new(); // hop -> (sent, lost)
    let mut destination = None;
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= to_ms)
    {
        if e.tool != Tool::Trace || e.target != target || !stations.contains(&e.station) {
            continue;
        }
        let Some(hop) = e.hop else { continue };
        let entry = per_hop.entry(hop).or_default();
        entry.0 += 1;
        if e.kind == Kind::Lost {
            entry.1 += 1;
        }
        if e.is_destination {
            destination = Some(hop);
        }
    }
    let max_hop = *per_hop.keys().next_back()?;
    let losses: Vec<Option<f64>> = (1..=max_hop)
        .map(|hop| {
            per_hop
                .get(&hop)
                .map(|(sent, lost)| f64::from(*lost) * 100.0 / f64::from(*sent))
        })
        .collect();
    let carried = crate::traceroute::carried_loss(&losses);
    let origin = carried.iter().position(|c| c.is_some_and(|c| c > 0.0))? as u8 + 1;
    (Some(origin) < destination).then_some((target, origin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::{Station, Store};

    const ALL: (i64, i64) = (i64::MIN, i64::MAX);

    fn ts(ms: i64) -> String {
        let base = chrono::DateTime::parse_from_rfc3339("2026-12-06T15:00:00+00:00").unwrap();
        (base + chrono::Duration::milliseconds(ms))
            .format("%Y-%m-%d %H:%M:%S%.3f %:z")
            .to_string()
    }

    /// One ping file: a sample every second for 120 s, `rtt(s)` gives each
    /// one (None = lost, Some(-1.0) = TOO_BIG), shifted by `skew_ms`.
    fn ping(
        target: &str,
        skew_ms: i64,
        rtt: impl Fn(i64) -> Option<f64>,
    ) -> (String, String, String) {
        let mut csv = String::from("timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n");
        for s in 0..120 {
            let status = match rtt(s) {
                None => "TIMEOUT;".to_string(),
                Some(r) if r < 0.0 => "TOO_BIG;".to_string(),
                Some(r) => format!("OK;{r:.3}"),
            };
            csv.push_str(&format!(
                "{};{target};{target};{s};{status};\n",
                ts(s * 1000 + skew_ms)
            ));
        }
        ("ping".into(), format!("ping_{target}.csv"), csv)
    }

    fn lost_at(secs: &'static [i64]) -> impl Fn(i64) -> Option<f64> {
        move |s| (!secs.contains(&s)).then_some(10.0)
    }

    fn station(id: &str) -> Station {
        Station {
            info: crate::logzip::StationInfo {
                id: id.into(),
                hostname: id.into(),
                os: "windows".into(),
                utc_offset: "+00:00".into(),
                version: "1.6.0".into(),
                exported_utc: String::new(),
            },
            local: false,
        }
    }

    fn run(store: &Store) -> Vec<Incident> {
        let visible = vec![true; store.stations.len()];
        incidents(store, &visible, ALL.0, ALL.1, &Thresholds::default())
    }

    fn two_targets(store: &mut Store, id: &str, a: &'static [i64], b: &'static [i64]) {
        store.add_files(
            station(id),
            [
                ping("1.1.1.1", 0, lost_at(a)),
                ping("8.8.8.8", 0, lost_at(b)),
            ]
            .into_iter(),
        );
    }

    #[test]
    fn loss_on_every_target_of_two_stations_is_a_shared_outage() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[60], &[60]);
        two_targets(&mut store, "B", &[60], &[60]);
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].scope, found[0].problem),
            (Scope::AllTargetsManyStations, Problem::Loss)
        );
        assert_eq!(found[0].stations.len(), 2);
    }

    #[test]
    fn loss_on_every_target_of_one_station_only() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[60], &[60]);
        two_targets(&mut store, "B", &[], &[]);
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].scope, Scope::AllTargetsOneStation);
        assert!(
            found[0].explanation.contains('A'),
            "{}",
            found[0].explanation
        );
    }

    #[test]
    fn same_target_lost_from_two_stations() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[], &[60]);
        two_targets(&mut store, "B", &[], &[60]);
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].scope, Scope::SameTargetManyStations);
        assert!(
            found[0].explanation.contains("8.8.8.8"),
            "{}",
            found[0].explanation
        );
    }

    #[test]
    fn one_target_on_one_station_is_isolated() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[], &[60]);
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].scope, Scope::SomeTargetsOneStation);
    }

    #[test]
    fn a_single_monitored_target_is_never_every_target() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [ping("8.8.8.8", 0, lost_at(&[60]))].into_iter(),
        );
        assert_eq!(run(&store)[0].scope, Scope::SomeTargetsOneStation);
    }

    #[test]
    fn clock_skew_under_the_window_still_groups() {
        for (skew, expected) in [(1400, 1), (2500, 2)] {
            let mut store = Store::default();
            store.add_files(
                station("A"),
                [ping("8.8.8.8", 0, lost_at(&[60]))].into_iter(),
            );
            store.add_files(
                station("B"),
                [ping("8.8.8.8", skew, lost_at(&[60]))].into_iter(),
            );
            assert_eq!(run(&store).len(), expected, "skew {skew} ms");
        }
    }

    #[test]
    fn spike_needs_both_thresholds() {
        let mut store = Store::default();
        // 10 ms, then 35 ms at 60 s (not 50 ms above), then 80 ms at 61 s.
        let rtt = |s: i64| {
            Some(match s {
                60 => 35.0,
                61 => 80.0,
                _ => 10.0,
            })
        };
        store.add_files(station("A"), [ping("8.8.8.8", 0, rtt)].into_iter());
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].problem, Problem::Latency);
        assert_eq!(
            found[0].start_ms,
            store
                .events
                .iter()
                .find(|e| e.kind == crate::console::Kind::Ok { rtt_us: 80_000 })
                .unwrap()
                .at_ms
        );

        // 100 ms, then 250 ms: 150 ms above but not 3x.
        let mut store = Store::default();
        let rtt = |s: i64| Some(if s == 60 { 250.0 } else { 100.0 });
        store.add_files(station("A"), [ping("8.8.8.8", 0, rtt)].into_iter());
        assert!(run(&store).is_empty());
    }

    fn dnsmon(failing: &[&str]) -> (String, String, String) {
        let mut csv = String::from("timestamp;server;type;query;status;rtt_ms;answer\n");
        for s in 0..120 {
            for server in ["8.8.8.8", "192.168.1.254"] {
                let status = if s == 60 && failing.contains(&server) {
                    "TIMEOUT;3000.000;"
                } else {
                    "OK;15.000;1.2.3.4"
                };
                csv.push_str(&format!(
                    "{};{server};A;google.fr;{status}\n",
                    ts(s * 1000 + 200)
                ));
            }
        }
        ("dns".into(), "dnsmon_a.csv".into(), csv)
    }

    #[test]
    fn dns_failing_while_pings_pass() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [
                ping("8.8.8.8", 0, lost_at(&[])),
                dnsmon(&["8.8.8.8", "192.168.1.254"]),
            ]
            .into_iter(),
        );
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].problem, Problem::Dns);
        assert!(
            found[0].explanation.contains("DNS fails while pings pass"),
            "{}",
            found[0].explanation
        );

        let mut store = Store::default();
        store.add_files(
            station("A"),
            [ping("8.8.8.8", 0, lost_at(&[])), dnsmon(&["192.168.1.254"])].into_iter(),
        );
        let found = run(&store);
        assert!(
            found[0]
                .explanation
                .contains("DNS server 192.168.1.254 fails"),
            "{}",
            found[0].explanation
        );
    }

    #[test]
    fn too_big_is_not_a_problem() {
        let mut store = Store::default();
        let rtt = |s: i64| Some(if s == 60 { -1.0 } else { 10.0 });
        store.add_files(station("A"), [ping("8.8.8.8", 0, rtt)].into_iter());
        assert!(run(&store).is_empty());
    }

    /// mtr file toward 8.8.8.8, hops 1..=5 (5 is 8.8.8.8); `lost(hop, s)`.
    fn mtr(lost: impl Fn(u8, i64) -> bool) -> (String, String, String) {
        let mut csv = String::from("timestamp;target;hop;ip;seq;status;rtt_ms\n");
        for s in 0..120 {
            for hop in 1..=5u8 {
                let ip = if hop == 5 {
                    "8.8.8.8".to_string()
                } else {
                    format!("10.0.0.{hop}")
                };
                let status = if lost(hop, s) {
                    "TIMEOUT;".to_string()
                } else {
                    format!("OK;{}.000", hop * 2)
                };
                csv.push_str(&format!(
                    "{};8.8.8.8;{hop};{ip};{s};{status}\n",
                    ts(s * 1000 + i64::from(hop) * 10)
                ));
            }
        }
        ("traceroute".into(), "mtr_8.8.8.8.csv".into(), csv)
    }

    #[test]
    fn loss_carried_from_hop_3_names_hop_3() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [mtr(|hop, s| s == 60 && hop >= 3)].into_iter(),
        );
        let found = run(&store);
        assert_eq!(found.len(), 1);
        let target = store
            .events
            .iter()
            .find(|e| e.is_destination)
            .unwrap()
            .target;
        assert_eq!(found[0].origin_hop, Some((target, 3)));
        assert!(
            found[0].explanation.contains("hop 3"),
            "{}",
            found[0].explanation
        );

        // Hop 2 alone (rate limit), destination fine: no incident.
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [mtr(|hop, s| s == 60 && hop == 2)].into_iter(),
        );
        assert!(run(&store).is_empty());
    }

    #[test]
    fn incidents_are_ordered_by_scope_then_problem_then_duration() {
        let mut store = Store::default();
        // 30 s: one sample of 8.8.8.8 on A; 60 s: everything on A and B;
        // 90-92 s: 8.8.8.8 on A, three samples (longer).
        two_targets(&mut store, "A", &[60], &[30, 60, 90, 91, 92]);
        two_targets(&mut store, "B", &[60], &[60]);
        let starts: Vec<(Scope, i64)> = run(&store)
            .iter()
            .map(|i| (i.scope, i.end_ms - i.start_ms))
            .collect();
        assert_eq!(starts.len(), 3);
        assert_eq!(starts[0].0, Scope::AllTargetsManyStations);
        assert_eq!(
            (starts[1].0, starts[1].1),
            (Scope::SomeTargetsOneStation, 2000)
        );
        assert_eq!(
            (starts[2].0, starts[2].1),
            (Scope::SomeTargetsOneStation, 0)
        );
    }
}
