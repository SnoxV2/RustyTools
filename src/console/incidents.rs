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
    /// The likely place in a few words ("Shared segment", "A's access").
    pub headline: String,
    pub explanation: String,
}

/// How far back a latency spike is compared.
const SPIKE_HISTORY_MS: i64 = 60_000;
const SPIKE_MIN_SAMPLES: usize = 5;

/// Consecutive problem samples of one target, with no good sample between
/// them: one outage, however far apart the probes are (a timed-out ping
/// waits for its timeout before the next one).
struct Episode {
    start: i64,
    end: i64,
    station: u16,
    target: u32,
    dns: bool,
    /// The log file: an episode never runs on into the next session.
    session: u32,
    problem: Problem,
}

/// A ping, or the traceroute probe of the target itself.
pub fn is_target_sample(e: &LogEvent) -> bool {
    e.tool == Tool::Ping || (e.tool == Tool::Trace && e.is_destination)
}

/// The RTTs of the last minute, kept sorted for the median.
#[derive(Default)]
struct RttWindow {
    samples: VecDeque<(i64, u32)>,
    sorted: Vec<u32>,
}

impl RttWindow {
    /// Median of the minute before `at`, if there are enough samples.
    fn median_before(&mut self, at: i64) -> Option<u32> {
        while let Some(&(t, rtt)) = self.samples.front() {
            if at - t <= SPIKE_HISTORY_MS {
                break;
            }
            self.samples.pop_front();
            if let Ok(i) = self.sorted.binary_search(&rtt) {
                self.sorted.remove(i);
            }
        }
        (self.sorted.len() >= SPIKE_MIN_SAMPLES).then(|| self.sorted[self.sorted.len() / 2])
    }

    fn push(&mut self, at: i64, rtt: u32) {
        self.samples.push_back((at, rtt));
        let i = self.sorted.partition_point(|r| *r < rtt);
        self.sorted.insert(i, rtt);
    }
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
    let shown = |station: u16| visible.get(usize::from(station)).copied().unwrap_or(false);
    let episodes = episodes(store, &shown, from_ms, to_ms, t);
    // Episodes that start together are one incident: the window absorbs
    // the clock difference between PCs and the spread of probe times.
    // Outages, latency spikes and hosts that never answered are grouped
    // apart: one starting by chance with another says nothing about it.
    let class = |ep: &Episode| (answered(store, ep), ep.problem == Problem::Latency);
    let mut out = Vec::new();
    for c in [(true, false), (true, true), (false, false), (false, true)] {
        let mut group: Vec<&Episode> = Vec::new();
        for ep in episodes.iter().filter(|ep| class(ep) == c) {
            if group
                .last()
                .is_some_and(|last| ep.start - last.start > t.window_ms)
            {
                out.push(classify(store, &group, &episodes, &shown, t));
                group.clear();
            }
            group.push(ep);
        }
        if !group.is_empty() {
            out.push(classify(store, &group, &episodes, &shown, t));
        }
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

/// Whether the episode's target answered at least once in its session.
fn answered(store: &Store, ep: &Episode) -> bool {
    store
        .coverage
        .get(&(ep.station, ep.target, ep.dns, ep.session))
        .is_some_and(|c| c.answered)
}

/// Loss, DNS failure and latency spike episodes, by start time.
fn episodes(
    store: &Store,
    shown: &dyn Fn(u16) -> bool,
    from_ms: i64,
    to_ms: i64,
    t: &Thresholds,
) -> Vec<Episode> {
    // Spikes compare with the minute before: start reading a minute early.
    let first = store
        .events
        .partition_point(|e| e.at_ms < from_ms.saturating_sub(SPIKE_HISTORY_MS));
    let mut windows: HashMap<(u16, u32), RttWindow> = HashMap::new();
    let mut open: HashMap<(u16, u32, bool, u32), Episode> = HashMap::new();
    let mut out = Vec::new();
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= to_ms)
    {
        let dns = e.tool == Tool::DnsMonitor;
        if !shown(e.station) || !(dns || is_target_sample(e)) {
            continue;
        }
        let problem = match e.kind {
            Kind::Lost => Some(Problem::Loss),
            Kind::DnsFail => Some(Problem::Dns),
            Kind::Ok { rtt_us } if !dns => {
                let window = windows.entry((e.station, e.target)).or_default();
                let spike = window.median_before(e.at_ms).is_some_and(|median| {
                    let (median, rtt) = (f64::from(median) / 1000.0, f64::from(rtt_us) / 1000.0);
                    rtt > t.spike_factor * median && rtt - median >= t.spike_min_ms
                });
                window.push(e.at_ms, rtt_us);
                spike.then_some(Problem::Latency)
            }
            Kind::Ok { .. } => None,
            // An answer about the path MTU, neither good nor bad.
            Kind::TooBig | Kind::Text => continue,
        };
        if e.at_ms < from_ms {
            continue;
        }
        let key = (e.station, e.target, dns, e.session);
        match problem {
            Some(p) => {
                let ep = open.entry(key).or_insert(Episode {
                    start: e.at_ms,
                    end: e.at_ms,
                    station: e.station,
                    target: e.target,
                    dns,
                    session: e.session,
                    problem: p,
                });
                ep.end = e.at_ms;
                ep.problem = ep.problem.min(p);
            }
            None => out.extend(open.remove(&key)),
        }
    }
    out.extend(open.into_values());
    out.sort_by_key(|ep| (ep.start, ep.station, ep.target));
    out
}

fn classify(
    store: &Store,
    group: &[&Episode],
    all: &[Episode],
    shown: &dyn Fn(u16) -> bool,
    t: &Thresholds,
) -> Incident {
    let start_ms = group[0].start;
    let end_ms = group.iter().map(|ep| ep.end).max().unwrap_or(start_ms);
    let problem = group
        .iter()
        .map(|ep| ep.problem)
        .min()
        .unwrap_or(Problem::Loss);
    // What each station lost: targets, and DNS servers apart.
    let mut targets: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
    let mut dns: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
    for ep in group {
        let map = if ep.dns { &mut dns } else { &mut targets };
        map.entry(ep.station).or_default().insert(ep.target);
    }
    // What a station was watching then: sampled around that time, answering
    // in that session, and not already down since before (a dead target
    // says nothing new).
    let monitored = |station: u16, is_dns: bool| -> BTreeSet<u32> {
        store
            .coverage
            .iter()
            .filter(|((s, _, d, _), c)| {
                *s == station
                    && *d == is_dns
                    && c.answered
                    && c.runs.iter().any(|(a, b)| *a <= start_ms && *b >= start_ms)
            })
            .map(|((_, target, _, _), _)| *target)
            .filter(|target| {
                !all.iter().any(|ep| {
                    ep.station == station
                        && ep.target == *target
                        && ep.dns == is_dns
                        && ep.start < start_ms - t.window_ms
                        && ep.end >= start_ms
                })
            })
            .collect()
    };
    // Stations that lost every target they watched, and among them those
    // that watched at least two (one target alone proves nothing).
    let lost_all: Vec<u16> = targets
        .iter()
        .filter(|(s, hit)| {
            let m = monitored(**s, false);
            !m.is_empty() && m.is_subset(hit)
        })
        .map(|(s, _)| *s)
        .collect();
    let strong: Vec<u16> = lost_all
        .iter()
        .copied()
        .filter(|s| monitored(*s, false).len() >= 2)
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
    // Hosts that never answered in their session are not an outage.
    let never_answered = group.iter().all(|ep| !answered(store, ep));
    let scope = if never_answered {
        Scope::SomeTargetsOneStation
    } else if lost_all.len() >= 2 && !strong.is_empty() {
        Scope::AllTargetsManyStations
    } else if !strong.is_empty() {
        Scope::AllTargetsOneStation
    } else if hit_from_many(&targets) || hit_from_many(&dns) {
        Scope::SameTargetManyStations
    } else {
        Scope::SomeTargetsOneStation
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
    let origin = target_list.iter().find_map(|target| {
        origin_hop(
            store,
            &stations,
            *target,
            start_ms - t.window_ms,
            end_ms + t.window_ms,
        )
    });

    let station_name = |s: u16| store.stations[usize::from(s)].info.id.as_str();
    let station_list = |ss: &[u16]| {
        ss.iter()
            .map(|s| station_name(*s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let names = |ids: &[u32]| {
        ids.iter()
            .map(|id| store.name(*id))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let verb = if problem == Problem::Latency {
        "slow (latency spike)"
    } else {
        "lost"
    };
    // Stations that watched these targets then and kept reaching them: the
    // targets were up, the fault is on the side of the stations that lost them.
    let reached_by: Vec<u16> = (0..store.stations.len() as u16)
        .filter(|s| shown(*s) && !targets.contains_key(s))
        .filter(|s| {
            let m = monitored(*s, false);
            target_list.iter().any(|t| m.contains(t))
        })
        .collect();
    let lost = names(&target_list);
    let who = station_list(&stations);
    let reachers = station_list(&reached_by);
    let reach = if reached_by.len() == 1 {
        "reaches"
    } else {
        "reach"
    };
    // Traceroute already places the fault: hops before it answer.
    let mut hop_told = false;
    let (mut headline, mut explanation) = if never_answered {
        let hosts: Vec<u32> = target_list.iter().chain(&dns_list).copied().collect();
        ("Never answered".to_string(), format!(
            "{} never answered from {} in this session: host down, wrong address, no route, or ICMP filtered",
            names(&hosts),
            station_list(&stations)
        ))
    } else if target_list.is_empty() {
        // DNS only.
        let who: Vec<u16> = dns.keys().copied().collect();
        let failing: BTreeSet<u32> = dns.values().flatten().copied().collect();
        let others: Vec<u32> = who
            .iter()
            .flat_map(|s| monitored(*s, true))
            .filter(|server| !failing.contains(server))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let pings_pass = who.iter().all(|s| !monitored(*s, false).is_empty());
        match (others.is_empty(), pings_pass) {
            (true, true) => ("DNS resolution".to_string(), format!(
                "Every DNS server fails from {} while pings pass: name resolution — DNS service, forwarder, or port 53 filtered",
                station_list(&who)
            )),
            (true, false) => ("DNS or network".to_string(), format!(
                "Every DNS server fails from {}, no ping to compare: DNS service, port 53 filtering, or the network",
                station_list(&who)
            )),
            (false, _) => (format!("DNS server {}", names(&dns_list)), format!(
                "DNS server {} fails from {} while {} {}: that server, or port 53 filtered on its path",
                names(&dns_list),
                station_list(&who),
                names(&others),
                if others.len() == 1 { "answers" } else { "answer" }
            )),
        }
    } else {
        match scope {
            Scope::AllTargetsManyStations => {
                let lost_from = station_list(&lost_all);
                if reached_by.is_empty() {
                    (format!("Upstream of {lost_from}"), format!(
                        "Every target {verb} from {lost_from} at once, no other station to compare: equipment they share (switch, router, firewall, WAN link) or the provider"
                    ))
                } else {
                    (format!("Network shared by {lost_from}"), format!(
                        "Every target {verb} from {lost_from} at once while {reachers} still {reach} them, so the targets are up: fault on equipment {lost_from} share — their switch, router, firewall or WAN link"
                    ))
                }
            }
            Scope::AllTargetsOneStation => {
                let only = strong[0];
                let name = station_name(only);
                let others: Vec<u16> = (0..store.stations.len() as u16)
                    .filter(|s| {
                        *s != only
                            && shown(*s)
                            && !lost_all.contains(s)
                            && !monitored(*s, false).is_empty()
                    })
                    .collect();
                match origin {
                    Some((_, 1, ip)) => {
                        hop_told = true;
                        let ip = ip.map(|id| format!(" ({})", store.name(id))).unwrap_or_default();
                        (format!("{name}'s connection (first hop down)"), format!(
                            "Every target {verb} from {name} and the first hop{ip} does not answer either: {name}'s NIC, cable, switch port, VLAN or Wi-Fi, or its gateway"
                        ))
                    }
                    Some((_, hop, ip)) => {
                        hop_told = true;
                        let ip = ip.map(|id| format!(" ({})", store.name(id))).unwrap_or_default();
                        let last = hop - 1;
                        let answering = if last == 1 {
                            "hop 1 answers".to_string()
                        } else {
                            format!("hops 1 to {last} answer")
                        };
                        (format!("Past hop {last} from {name}"), format!(
                            "Every target {verb} from {name}; traceroute: {answering}, loss starts at hop {hop}{ip}. {name}'s own connection works: fault on the link or router after hop {last} — WAN link, provider or next router"
                        ))
                    }
                    None if !others.is_empty() => (format!("{name}'s connection"), format!(
                        "Every target {verb} from {name} only while {} {}: {name}'s NIC, cable, switch port, VLAN, Wi-Fi or gateway",
                        station_list(&others),
                        if others.len() == 1 { "is fine" } else { "are fine" }
                    )),
                    None => (format!("{name}'s connection or upstream"), format!(
                        "Every target {verb} from {name}, no other station to compare: {name}'s connection (NIC, cable, switch port, VLAN, Wi-Fi), its gateway, or anything upstream (firewall, WAN, provider). Import another station's logs to narrow it down"
                    )),
                }
            }
            Scope::SameTargetManyStations => {
                if reached_by.is_empty() {
                    (format!("{lost} or its network"), format!(
                        "{lost} {verb} from {who} while their other targets answer: {lost} is down or unreachable on its side — the host, its switch, a firewall in front of it, the remote site link"
                    ))
                } else {
                    (format!("Path from {who} to {lost}"), format!(
                        "{lost} {verb} from {who} while {reachers} still {reach} it, so it is up: route, firewall rule or link on the path from {who}"
                    ))
                }
            }
            Scope::SomeTargetsOneStation => {
                let s = stations[0];
                let name = station_name(s);
                let hit = targets.get(&s).cloned().unwrap_or_default();
                let others_answer = monitored(s, false).iter().any(|t| !hit.contains(t));
                match (others_answer, reached_by.is_empty()) {
                    (true, false) => (format!("Path from {name} to {lost}"), format!(
                        "{lost} {verb} from {name} only: its other targets answer and {reachers} still {reach} {lost} — route, firewall rule or ACL between {name} and {lost}"
                    )),
                    (true, true) => (format!("{lost} or the path to it"), format!(
                        "{lost} {verb} from {name} while its other targets answer, no other station watching it: the host, or the route or firewall rule toward it"
                    )),
                    (false, _) => (format!("{lost}, its path or {name}"), format!(
                        "{lost} {verb} from {name}, nothing else to compare: the host, its path, or {name}'s connection"
                    )),
                }
            }
        }
    };
    if !never_answered && !target_list.is_empty() && !dns_list.is_empty() {
        explanation.push_str("; DNS failed too");
    }
    if let Some((_, hop, ip)) = origin.filter(|_| !hop_told) {
        let ip = ip
            .map(|id| format!(" ({})", store.name(id)))
            .unwrap_or_default();
        explanation.push_str(&format!("; traceroute: loss starts at hop {hop}{ip}"));
        headline.push_str(&format!(" · from hop {hop}"));
    }
    Incident {
        start_ms,
        end_ms,
        scope,
        problem,
        stations,
        targets: target_list,
        dns_servers: dns_list,
        headline,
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
) -> Option<(u32, u8, Option<u32>)> {
    let first = store.events.partition_point(|e| e.at_ms < from_ms);
    let mut per_hop: BTreeMap<u8, (u32, u32)> = BTreeMap::new(); // hop -> (sent, lost)
    let mut hop_ip: BTreeMap<u8, u32> = BTreeMap::new();
    let mut destination = None;
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= to_ms)
    {
        if e.tool != Tool::Trace || e.target != target || !stations.contains(&e.station) {
            continue;
        }
        let Some(hop) = e.hop else { continue };
        if let Some(ip) = e.text {
            hop_ip.insert(hop, ip);
        }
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
    (Some(origin) < destination).then(|| (target, origin, hop_ip.get(&origin).copied()))
}

/// One row of the Console timeline: a target (or DNS server) as one station
/// saw it.
#[derive(Clone, Debug)]
pub struct Lane {
    pub station: u16,
    pub target: u32,
    pub dns: bool,
    /// Stretches lost (failed, for DNS): from the first bad sample to the
    /// next good one, or to the last bad one when none came back.
    pub down: Vec<(i64, i64)>,
    /// At least one good answer in the period.
    pub answered: bool,
}

/// The rows of `[from_ms, to_ms]`, by station then target name.
pub fn lanes(store: &Store, visible: &[bool], from_ms: i64, to_ms: i64) -> Vec<Lane> {
    // The bool: a bad stretch is still open.
    let mut map: HashMap<(u16, bool, u32), (Lane, bool)> = HashMap::new();
    let first = store.events.partition_point(|e| e.at_ms < from_ms);
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= to_ms)
    {
        let dns = e.tool == Tool::DnsMonitor;
        if !visible
            .get(usize::from(e.station))
            .copied()
            .unwrap_or(false)
            || !(dns || is_target_sample(e))
        {
            continue;
        }
        let bad = match e.kind {
            Kind::Lost | Kind::DnsFail => true,
            Kind::Ok { .. } => false,
            Kind::TooBig | Kind::Text => continue,
        };
        let (lane, open) = map.entry((e.station, dns, e.target)).or_insert_with(|| {
            let lane = Lane {
                station: e.station,
                target: e.target,
                dns,
                down: Vec::new(),
                answered: false,
            };
            (lane, false)
        });
        match (bad, *open) {
            (true, false) => lane.down.push((e.at_ms, e.at_ms)),
            (true, true) | (false, true) => {
                if let Some(last) = lane.down.last_mut() {
                    last.1 = e.at_ms;
                }
            }
            (false, false) => {}
        }
        *open = bad;
        lane.answered |= !bad;
    }
    let mut out: Vec<Lane> = map.into_values().map(|(lane, _)| lane).collect();
    out.sort_by(|a, b| {
        (a.station, a.dns, store.name(a.target)).cmp(&(b.station, b.dns, store.name(b.target)))
    });
    out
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
            source_id: id.into(),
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

    /// A ping file from explicit samples: (ms, rtt), None = lost.
    fn ping_at(target: &str, samples: &[(i64, Option<f64>)]) -> (String, String, String) {
        let mut csv = String::from(
            "timestamp;target;ip;seq;status;rtt_ms;jitter_ms
",
        );
        for (i, (ms, rtt)) in samples.iter().enumerate() {
            let status = rtt.map_or("TIMEOUT;".to_string(), |r| format!("OK;{r:.3}"));
            csv.push_str(&format!(
                "{};{target};{target};{i};{status};
",
                ts(*ms)
            ));
        }
        ("ping".into(), format!("ping_{target}.csv"), csv)
    }

    /// OK every second, except lost from `down.0` to `down.1` s, one probe
    /// every 2.01 s (the default 2 s timeout plus overhead).
    fn outage(down: (i64, i64), len_s: i64) -> Vec<(i64, Option<f64>)> {
        let mut out: Vec<(i64, Option<f64>)> =
            (0..down.0).map(|s| (s * 1000, Some(10.0))).collect();
        let mut ms = down.0 * 1000;
        while ms < down.1 * 1000 {
            out.push((ms, None));
            ms += 2010;
        }
        out.extend((down.1..len_s).map(|s| (s * 1000, Some(10.0))));
        out
    }

    #[test]
    fn a_shared_outage_names_the_shared_segment() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[60], &[60]);
        two_targets(&mut store, "B", &[60], &[60]);
        let e = &run(&store)[0].explanation;
        assert!(e.contains("A, B") && e.contains("they share"), "{e}");
    }

    /// Ping files of one session (one file each), all probes lost, every
    /// 2.01 s from `from_s` to `to_s`.
    fn dead_session(
        target: &str,
        session: &str,
        from_s: i64,
        to_s: i64,
    ) -> (String, String, String) {
        let mut csv = String::from("timestamp;target;ip;seq;status;rtt_ms;jitter_ms\n");
        let mut ms = from_s * 1000;
        while ms < to_s * 1000 {
            csv.push_str(&format!("{};{target};{target};0;TIMEOUT;;\n", ts(ms)));
            ms += 2010;
        }
        ("ping".into(), format!("ping_{session}_{target}.csv"), csv)
    }

    #[test]
    fn a_new_ping_session_is_a_new_incident() {
        // Two hosts that never answer, pinged, stopped, pinged again later.
        for gap_s in [300, 20] {
            let mut store = Store::default();
            let second = 60 + gap_s;
            store.add_files(
                station("A"),
                [
                    dead_session("192.168.10.10", "1", 0, 60),
                    dead_session("192.168.10.11", "1", 0, 60),
                    dead_session("192.168.10.10", "2", second, second + 60),
                    dead_session("192.168.10.11", "2", second, second + 60),
                ]
                .into_iter(),
            );
            let found = run(&store);
            assert_eq!(found.len(), 2, "gap {gap_s} s: {found:#?}");
            assert!(found.iter().all(|i| i.end_ms - i.start_ms < 61_000));
        }
    }

    #[test]
    fn a_host_that_never_answered_is_not_an_outage() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [
                dead_session("192.168.10.10", "1", 0, 60),
                dead_session("192.168.10.11", "1", 0, 60),
            ]
            .into_iter(),
        );
        let found = run(&store);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].scope, Scope::SomeTargetsOneStation);
        let e = &found[0].explanation;
        assert!(
            e.contains("never answered") && e.contains("ICMP filtered"),
            "{e}"
        );
    }

    #[test]
    fn a_dead_host_pinged_during_an_outage_elsewhere_stays_apart() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[], &[60]);
        two_targets(&mut store, "B", &[], &[60]);
        store.add_files(
            station("C"),
            [dead_session("192.168.10.10", "1", 60, 90)].into_iter(),
        );
        let found = run(&store);
        assert_eq!(found.len(), 2, "{found:#?}");
        assert_eq!(found[0].scope, Scope::SameTargetManyStations);
        assert_eq!(found[0].stations.len(), 2, "{found:#?}");
        assert!(
            !found[0].explanation.contains("192.168.10.10"),
            "{found:#?}"
        );
        assert!(
            found[1].explanation.contains("never answered from C"),
            "{found:#?}"
        );
    }

    #[test]
    fn a_spike_during_an_outage_elsewhere_is_its_own_incident() {
        let mut store = Store::default();
        let spike = |s: i64| Some(if s == 60 { 250.0 } else { 10.0 });
        store.add_files(
            station("A"),
            [ping("1.1.1.1", 0, spike), ping("8.8.8.8", 0, lost_at(&[]))].into_iter(),
        );
        two_targets(&mut store, "B", &[60], &[60]);
        let found = run(&store);
        assert_eq!(found.len(), 2, "{found:#?}");
        assert_eq!(
            (found[0].problem, found[0].stations.len()),
            (Problem::Loss, 1)
        );
        assert_eq!(
            (found[1].problem, found[1].stations.len()),
            (Problem::Latency, 1)
        );
        assert!(found[1].explanation.contains("latency spike"), "{found:#?}");
    }

    #[test]
    fn lanes_show_each_outage_until_the_target_answers_again() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [
                ping("1.1.1.1", 0, lost_at(&[30, 31, 32])),
                ping("10.9.9.9", 0, |_| None),
            ]
            .into_iter(),
        );
        let base = store.events[0].at_ms;
        let found = lanes(&store, &[true], ALL.0, ALL.1);
        let rows: Vec<_> = found
            .iter()
            .map(|l| {
                let down = l.down.iter().map(|(a, b)| (a - base, b - base)).collect();
                (store.name(l.target), down, l.answered)
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("1.1.1.1", vec![(30_000, 33_000)], true),
                ("10.9.9.9", vec![(0, 119_000)], false),
            ]
        );
        assert!(lanes(&store, &[false], ALL.0, ALL.1).is_empty());
    }

    #[test]
    fn losses_two_seconds_apart_are_one_incident() {
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [ping_at("8.8.8.8", &outage((60, 120), 180))].into_iter(),
        );
        let found = run(&store);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert!(found[0].end_ms - found[0].start_ms > 55_000);
    }

    #[test]
    fn an_always_dead_target_neither_links_nor_dilutes_incidents() {
        let mut store = Store::default();
        let dead: Vec<(i64, Option<f64>)> = (0..150).map(|i| (i * 2010, None)).collect();
        store.add_files(
            station("A"),
            [
                ping("1.1.1.1", 0, lost_at(&[60])),
                ping("8.8.8.8", 0, lost_at(&[60, 100])),
                ping_at("10.9.9.9", &dead),
            ]
            .into_iter(),
        );
        let found = run(&store);
        // The dead target once, the outage at 60 s on every live target, 8.8.8.8 at 100 s.
        assert_eq!(found.len(), 3, "{found:#?}");
        assert!(found
            .iter()
            .any(|i| i.scope == Scope::AllTargetsOneStation && i.targets.len() == 2));
    }

    #[test]
    fn every_target_lost_with_no_other_station_is_not_blamed_on_wifi() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[60], &[60]);
        let found = run(&store);
        assert_eq!(found[0].scope, Scope::AllTargetsOneStation);
        let e = &found[0].explanation;
        assert!(
            e.contains("no other station to compare") && e.contains("connection"),
            "{e}"
        );
        assert!(!e.contains("Wi-Fi") || e.contains("switch"), "{e}");
    }

    #[test]
    fn a_one_target_station_losing_everything_too_makes_it_shared() {
        let mut store = Store::default();
        two_targets(&mut store, "A", &[60], &[60]);
        store.add_files(
            station("B"),
            [ping("1.1.1.1", 0, lost_at(&[60]))].into_iter(),
        );
        assert_eq!(run(&store)[0].scope, Scope::AllTargetsManyStations);
    }

    #[test]
    fn a_target_pinged_on_another_day_is_not_monitored() {
        let mut store = Store::default();
        let router: Vec<(i64, Option<f64>)> = (0..10)
            .chain(10_000..10_010)
            .map(|s| (s * 1000, Some(1.0)))
            .collect();
        store.add_files(
            station("A"),
            [
                ping("1.1.1.1", 0, lost_at(&[60])),
                ping("8.8.8.8", 0, lost_at(&[60])),
                ping_at("192.168.1.254", &router),
            ]
            .into_iter(),
        );
        assert_eq!(run(&store)[0].scope, Scope::AllTargetsOneStation);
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
        let e = &found[0].explanation;
        assert!(
            e.contains("from A only") && e.contains("switch port"),
            "{e}"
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
        let e = &found[0].explanation;
        assert!(e.contains("8.8.8.8") && e.contains("firewall"), "{e}");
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

    #[test]
    fn headlines_name_the_likely_place_in_a_few_words() {
        type Build<'a> = &'a dyn Fn(&mut Store);
        let fine = |s: &mut Store, id: &str| two_targets(s, id, &[], &[]);
        let cases: [(Build, &str); 11] = [
            (
                &|s| {
                    two_targets(s, "A", &[60], &[60]);
                    two_targets(s, "B", &[60], &[60]);
                },
                "Upstream of A, B",
            ),
            (
                &|s| {
                    two_targets(s, "A", &[60], &[60]);
                    two_targets(s, "B", &[60], &[60]);
                    fine(s, "C");
                },
                "Network shared by A, B",
            ),
            (
                &|s| {
                    two_targets(s, "A", &[60], &[60]);
                    fine(s, "B");
                },
                "A's connection",
            ),
            (
                &|s| two_targets(s, "A", &[60], &[60]),
                "A's connection or upstream",
            ),
            (
                &|s| {
                    two_targets(s, "A", &[], &[60]);
                    two_targets(s, "B", &[], &[60]);
                },
                "8.8.8.8 or its network",
            ),
            (
                &|s| {
                    two_targets(s, "A", &[], &[60]);
                    two_targets(s, "B", &[], &[60]);
                    fine(s, "C");
                },
                "Path from A, B to 8.8.8.8",
            ),
            (
                &|s| two_targets(s, "A", &[], &[60]),
                "8.8.8.8 or the path to it",
            ),
            (
                &|s| {
                    two_targets(s, "A", &[], &[60]);
                    fine(s, "B");
                },
                "Path from A to 8.8.8.8",
            ),
            (
                &|s| {
                    s.add_files(
                        station("A"),
                        [dead_session("192.168.10.10", "1", 0, 60)].into_iter(),
                    )
                },
                "Never answered",
            ),
            (
                &|s| {
                    s.add_files(
                        station("A"),
                        [ping("8.8.8.8", 0, lost_at(&[])), dnsmon(&["192.168.1.254"])].into_iter(),
                    )
                },
                "DNS server 192.168.1.254",
            ),
            (
                // The station loses everything, but traceroute shows hops 1
                // and 2 answering: its own connection works.
                &|s| {
                    s.add_files(
                        station("A"),
                        [
                            mtr(|hop, s| s == 60 && hop >= 3),
                            ping("1.1.1.1", 0, lost_at(&[60])),
                        ]
                        .into_iter(),
                    )
                },
                "Past hop 2 from A",
            ),
        ];
        for (build, expected) in cases {
            assert_eq!(headline(build), expected);
        }
    }

    fn headline(build: &dyn Fn(&mut Store)) -> String {
        let mut store = Store::default();
        build(&mut store);
        run(&store)[0].headline.clone()
    }

    #[test]
    fn a_first_hop_down_blames_the_station_connection() {
        let h = headline(&|s| {
            s.add_files(
                station("A"),
                [mtr(|_, s| s == 60), ping("1.1.1.1", 0, lost_at(&[60]))].into_iter(),
            )
        });
        assert_eq!(h, "A's connection (first hop down)");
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
        let e = &found[0].explanation;
        assert!(
            e.contains("Every DNS server fails from A while pings pass"),
            "{e}"
        );

        let mut store = Store::default();
        store.add_files(
            station("A"),
            [ping("8.8.8.8", 0, lost_at(&[])), dnsmon(&["192.168.1.254"])].into_iter(),
        );
        let found = run(&store);
        let e = &found[0].explanation;
        assert!(
            e.contains("DNS server 192.168.1.254 fails from A while 8.8.8.8 answers"),
            "{e}"
        );

        // No ping running: nothing says the network is fine.
        let mut store = Store::default();
        store.add_files(
            station("A"),
            [dnsmon(&["8.8.8.8", "192.168.1.254"])].into_iter(),
        );
        let e = &run(&store)[0].explanation;
        assert!(
            e.contains("no ping to compare") && !e.contains("pings pass"),
            "{e}"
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
        let e = &found[0].explanation;
        assert!(e.contains("loss starts at hop 3 (10.0.0.3)"), "{e}");
        assert!(
            found[0].headline.ends_with(" · from hop 3"),
            "{}",
            found[0].headline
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
