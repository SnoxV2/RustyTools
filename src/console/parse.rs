//! One parser per log format. Bad lines are skipped, never the whole file.

use chrono::{DateTime, LocalResult, NaiveDateTime, TimeZone};

use super::{Kind, LogEvent, Store, Tool};

/// How to read a timestamp written before logs carried their UTC offset.
pub enum Fallback {
    /// This PC's zone (its own old logs).
    Local,
    /// The offset an imported station exported with.
    Offset(chrono::FixedOffset),
}

/// Milliseconds since the epoch (UTC), and whether the time is approximate
/// (an old timestamp without offset).
pub fn parse_time(s: &str, fallback: &Fallback) -> Option<(i64, bool)> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.3f %:z") {
        return Some((t.timestamp_millis(), false));
    }
    let naive = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.3f").ok()?;
    let ms = match fallback {
        Fallback::Offset(o) => pick(o.from_local_datetime(&naive))?.timestamp_millis(),
        // The hour skipped by a DST change does not exist: read it an hour later.
        Fallback::Local => pick(chrono::Local.from_local_datetime(&naive))
            .or_else(|| {
                pick(chrono::Local.from_local_datetime(&(naive + chrono::Duration::hours(1))))
            })?
            .timestamp_millis(),
    };
    Some((ms, true))
}

/// The repeated hour of a DST change is ambiguous: take the earlier one.
pub(super) fn pick<T>(r: LocalResult<T>) -> Option<T> {
    match r {
        LocalResult::Single(t) | LocalResult::Ambiguous(t, _) => Some(t),
        LocalResult::None => None,
    }
}

/// What a file holds, from its name.
fn tool_of(name: &str) -> Tool {
    [
        ("ping_", Tool::Ping),
        ("mtr_", Tool::Trace),
        ("discovery_", Tool::TraceDiscovery),
        ("dnsmon_", Tool::DnsMonitor),
        ("dns_", Tool::Dns),
        ("arp_", Tool::Arp),
        ("mtu_", Tool::Mtu),
        ("packet_", Tool::Packet),
        ("netconfig_", Tool::NetConfig),
    ]
    .into_iter()
    .find(|(prefix, _)| name.starts_with(prefix))
    .map_or(Tool::Speedtest, |(_, tool)| tool)
}

fn rtt_us(field: &str) -> Option<u32> {
    let ms: f64 = field.trim().parse().ok()?;
    (ms.is_finite() && ms >= 0.0).then(|| (ms * 1000.0).round() as u32)
}

/// Adds the events of one file to `store`.
pub(super) fn parse_file(
    store: &mut Store,
    station: u16,
    name: &str,
    content: &str,
    fb: &Fallback,
) {
    let tool = tool_of(name);
    match tool {
        Tool::Ping => parse_ping(store, station, content, fb),
        Tool::Trace => parse_mtr(store, station, content, fb),
        Tool::DnsMonitor => parse_dnsmon(store, station, content, fb),
        _ => parse_text(store, station, tool, content, fb),
    }
}

fn event(station: u16, tool: Tool, at: (i64, bool), target: u32, kind: Kind) -> LogEvent {
    LogEvent {
        at_ms: at.0,
        station,
        tool,
        target,
        hop: None,
        is_destination: false,
        kind,
        approx_time: at.1,
        text: None,
    }
}

/// Status column of ping and traceroute CSVs. None: unreadable line.
fn probe_kind(status: &str, rtt: &str) -> Option<Kind> {
    Some(match status {
        "OK" => Kind::Ok {
            rtt_us: rtt_us(rtt)?,
        },
        "TIMEOUT" => Kind::Lost,
        "TOO_BIG" => Kind::TooBig,
        s if s.starts_with("ERROR") => Kind::Lost,
        _ => return None,
    })
}

/// `timestamp;target;ip;seq;status;rtt_ms;jitter_ms`
fn parse_ping(store: &mut Store, station: u16, content: &str, fb: &Fallback) {
    for line in content.lines() {
        let f: Vec<&str> = line.split(';').collect();
        let [ts, target, _ip, _seq, status, rtt, _jitter] = f[..] else {
            continue;
        };
        let (Some(at), Some(kind)) = (parse_time(ts, fb), probe_kind(status, rtt)) else {
            continue;
        };
        let mut e = event(station, Tool::Ping, at, store.intern(target), kind);
        if status.starts_with("ERROR") {
            e.text = Some(store.intern(status));
        }
        store.events.push(e);
    }
}

/// `timestamp;target;hop;ip;seq;status;rtt_ms`. The destination is the
/// target when it is an IP, else the address of the highest hop.
fn parse_mtr(store: &mut Store, station: u16, content: &str, fb: &Fallback) {
    // Two passes over the text, not a copy of every row: a week-long
    // traceroute file holds millions of them.
    let rows = || {
        content
            .lines()
            .map(|l| l.split(';').collect::<Vec<_>>())
            .filter(|f| f.len() == 7)
    };
    let highest = rows()
        .filter_map(|f| Some((f[2].parse::<u8>().ok()?, f[3])))
        .max_by_key(|(hop, _)| *hop)
        .map(|(_, ip)| ip);
    for f in rows() {
        let [ts, target, hop, ip, _seq, status, rtt] = f[..] else {
            continue;
        };
        let (Some(at), Some(kind)) = (parse_time(ts, fb), probe_kind(status, rtt)) else {
            continue;
        };
        let destination = if target.parse::<std::net::IpAddr>().is_ok() {
            ip == target
        } else {
            Some(ip) == highest
        };
        let mut e = event(station, Tool::Trace, at, store.intern(target), kind);
        e.hop = hop.parse().ok();
        e.is_destination = destination;
        e.text = Some(store.intern(ip));
        store.events.push(e);
    }
}

/// `timestamp;server;type;query;status;rtt_ms;answer`
fn parse_dnsmon(store: &mut Store, station: u16, content: &str, fb: &Fallback) {
    for line in content.lines() {
        let f: Vec<&str> = line.split(';').collect();
        let [ts, server, rtype, query, status, rtt, answer] = f[..] else {
            continue;
        };
        let Some(at) = parse_time(ts, fb) else {
            continue;
        };
        let (kind, outcome) = match status {
            "OK" => match rtt_us(rtt) {
                Some(rtt_us) => (Kind::Ok { rtt_us }, answer),
                None => continue,
            },
            "TIMEOUT" => (Kind::DnsFail, status),
            s if s.starts_with("ERROR") => (Kind::DnsFail, s),
            _ => continue,
        };
        let mut e = event(station, Tool::DnsMonitor, at, store.intern(server), kind);
        e.text = Some(store.intern(&format!("{query} {rtype} -> {outcome}")));
        store.events.push(e);
    }
}

/// Text logs and the other CSVs: a line starts with `[time]` or `time;`.
/// Other lines continue the previous event (multi-line output, tables).
fn parse_text(store: &mut Store, station: u16, tool: Tool, content: &str, fb: &Fallback) {
    let mut current: Option<(LogEvent, String)> = None;
    let blank = store.intern("");
    for line in content.lines() {
        let stamped = line
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
            .or_else(|| line.split_once(';'))
            .and_then(|(ts, rest)| Some((parse_time(ts, fb)?, rest.trim_start())))
            .or_else(|| {
                // Report headers: "... — generated <time>"
                let (_, ts) = line.rsplit_once(" generated ")?;
                Some((parse_time(ts, fb)?, line))
            });
        match stamped {
            Some((at, text)) => {
                if let Some((e, text)) = current.take() {
                    store.push_text(e, &text);
                }
                current = Some((
                    event(station, tool, at, blank, Kind::Text),
                    text.to_string(),
                ));
            }
            None => {
                if let Some((_, text)) = &mut current {
                    text.push('\n');
                    text.push_str(line);
                }
            }
        }
    }
    if let Some((e, text)) = current {
        store.push_text(e, &text);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use chrono::{FixedOffset, TimeZone};

    pub(crate) fn utc_ms(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32, ms: i64) -> i64 {
        chrono::Utc
            .with_ymd_and_hms(y, mo, d, h, mi, s)
            .unwrap()
            .timestamp_millis()
            + ms
    }

    #[test]
    fn new_and_old_timestamps() {
        assert_eq!(
            parse_time("2026-12-06 15:30:04.123 +01:00", &Fallback::Local),
            Some((utc_ms(2026, 12, 6, 14, 30, 4, 123), false))
        );
        let paris_winter = Fallback::Offset(FixedOffset::east_opt(3600).unwrap());
        assert_eq!(
            parse_time("2026-12-06 15:30:04.123", &paris_winter),
            Some((utc_ms(2026, 12, 6, 14, 30, 4, 123), true))
        );
        assert_eq!(parse_time("garbage", &Fallback::Local), None);
        assert_eq!(parse_time("2026-12-06 15:3", &Fallback::Local), None);
    }

    #[test]
    fn ambiguous_local_time_takes_the_earlier_instant() {
        assert_eq!(pick(chrono::LocalResult::Ambiguous(1, 2)), Some(1));
        assert_eq!(pick(chrono::LocalResult::Single(3)), Some(3));
        assert_eq!(pick::<i32>(chrono::LocalResult::None), None);
        // An old local time always parses, whatever the zone of this PC.
        assert!(parse_time("2026-03-29 02:30:00.000", &Fallback::Local).is_some());
        assert!(parse_time("2026-10-25 02:30:00.000", &Fallback::Local).is_some());
    }
}
