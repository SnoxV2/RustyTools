# Log Export and Correlation Console Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Timestamps with UTC offset and a station ID in every log, a DNS monitoring mode, a zip export of all logs, and a Console tab that loads local logs plus imported zips and shows classified incidents, graphs and the raw timeline over a chosen period.

**Architecture:** Log files stay the only source. `logzip.rs` writes and reads export zips. `console/` parses every log format into one compact, UTC-sorted event list (`Store`) and computes incidents from it, with no UI code. `app/console_tab.rs` loads in a background thread and draws period selector, incidents, graphs and timeline.

**Tech Stack:** Rust (MSRV 1.88), eframe/egui 0.31, egui_plot 0.31, chrono, serde_json, rfd, new dependency `zip`.

**Spec:** `docs/superpowers/specs/2026-12-06-log-console-design.md`

## Global Constraints

- MSRV 1.88: every new dependency version must build with `cargo +1.88 check` (CI also builds on ubuntu, macos, windows).
- Log timestamp format: `2026-12-06 15:30:04.123 +01:00` (chrono `%Y-%m-%d %H:%M:%S%.3f %:z`). On-screen timestamps do not change.
- A background thread that sends an `Event` must call `ctx.request_repaint()` (follow how existing modules do it).
- Never touch a file in the log folder that `util::is_our_log` does not recognize.
- Imported zips are never written to disk; total uncompressed size capped at 2 GB.
- Grouping window default 2 s; latency spike = RTT > 3× median of the previous 60 s and ≥ 50 ms above it; all three are settings.
- UI text in English; repo content in English. Tests live in `#[cfg(test)] mod tests` inside each file, as elsewhere in the repo.
- Each task ends with `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` clean, then a commit ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A log line cut in half (app killed mid-write) or a stray non-UTF-8 byte: that line is skipped, the rest of the file still loads. Test in Task 4.
2. A zip that is not a RustyTools export (no `station.json`), a corrupt zip, or one that inflates past 2 GB: refused with a clear message, nothing loaded, no crash. Test in Task 3.
3. A log folder that is empty or does not exist yet: the console shows "No logs in this period", not an error. Test in Task 4.
4. Old logs written in the repeated hour of a DST change (ambiguous local time) or the skipped hour (non-existent): parsed to the earlier instant, flagged approximate, never dropped. Test in Task 4.
5. A station that monitors a single target: its losses are never classified "every target". Test in Task 5.

---

## File Structure

- Modify `src/util.rs`: log time helpers; `is_our_log` becomes `pub(crate)`; `LOG_FILES` gains the DNS monitoring prefix; a `pub(crate) fn log_files(base) -> Vec<(sub, PathBuf)>` listing our files.
- Modify `src/settings.rs`: `station_id`, console thresholds.
- Modify every log writer (`ping.rs`, `traceroute.rs`, `dns.rs`, `arp.rs`, `mtu.rs`, `packet.rs`, `netconfig.rs`, `speedtest.rs`): log timestamps.
- Modify `src/dns.rs`, `src/app/dns_tab.rs`: monitoring mode.
- Create `src/logzip.rs`: `StationInfo`, `export_zip`, `read_zip`.
- Create `src/console.rs` (types, `Store`, loading) with `src/console/parse.rs` (one parser per log format, timestamp parsing) and `src/console/incidents.rs` (spikes, grouping, classification).
- Move `carried_loss` from `src/app/trace_tab.rs` to `src/traceroute.rs` as `pub fn` (shared with incidents).
- Create `src/app/console_tab.rs`; modify `src/app.rs` (Tab, nav, Event), `src/app/settings_tab.rs` (station ID, export button).
- Modify `README.md`.

---

### Task 1: Timestamps with UTC offset and station ID

**Files:**
- Modify: `src/util.rs`, `src/settings.rs`, `src/app/settings_tab.rs`, and the log writes in `src/ping.rs`, `src/traceroute.rs`, `src/dns.rs`, `src/arp.rs`, `src/mtu.rs`, `src/packet.rs`, `src/netconfig.rs`, `src/speedtest.rs` (and `src/speedtest/` if it writes logs)

**Interfaces:**
- Produces: `util::log_time(t: &chrono::DateTime<chrono::Local>) -> String`, `util::now_log_str() -> String`, `AppConfig::station_id: String` (default `""`), `AppConfig::station_name(&self) -> String` (trimmed `station_id`, or the hostname when empty).

- [ ] **Step 1: Write the failing tests** (in `util.rs` and `settings.rs`)

```rust
#[test]
fn log_time_carries_the_utc_offset() {
    let t = chrono::FixedOffset::east_opt(3600).unwrap()
        .with_ymd_and_hms(2026, 12, 6, 15, 30, 4).unwrap()
        + chrono::Duration::milliseconds(123);
    assert_eq!(log_time(&t.with_timezone(&chrono::Local)).len(), 30);
    let s = now_log_str();
    assert!(chrono::DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.3f %:z").is_ok(), "{s}");
}

#[test]
fn station_name_defaults_to_the_hostname() {
    let mut cfg = AppConfig::default();
    assert_eq!(cfg.station_name(), gethostname::gethostname().to_string_lossy());
    cfg.station_id = "  Salon ".into();
    assert_eq!(cfg.station_name(), "Salon");
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test log_time_carries station_name_defaults`
Expected: FAIL, functions not defined.

- [ ] **Step 3: Implement**

`log_time` formats with `%Y-%m-%d %H:%M:%S%.3f %:z`; `now_log_str()` is `log_time(&Local::now())`. `now_str()` stays for the screen. In every writer, the string written to a file uses the log form; where one timestamp feeds both the file and an event (ping, traceroute, dns), take `Local::now()` once and derive both strings from it. Settings page: a "Station ID" text field above the log folder, hint text = hostname, with a line saying it names this PC in exports and in the Console.

- [ ] **Step 4: Run the tests and a live check**

Run: `cargo test`, then run the app, ping 1.1.1.1 for 3 s, and check the new `ping_*.csv` lines end their timestamp with ` +01:00` (or the local offset).
Expected: all tests pass; CSV timestamps carry the offset.

- [ ] **Step 5: Commit** — `Logs: write the UTC offset with every timestamp, add a station ID`

---

### Task 2: DNS monitoring mode

**Files:**
- Modify: `src/dns.rs`, `src/app/dns_tab.rs`, `src/util.rs` (`LOG_FILES`), `src/settings.rs`

**Interfaces:**
- Consumes: `util::now_log_str()` / `util::log_time` (Task 1).
- Produces: `DnsParams::repeat: Option<Duration>`; `dns::start(..) -> Result<DnsSession, String>` with `pub struct DnsSession { pub log_file: PathBuf, stop: Arc<AtomicBool> }` and `fn stop(&self)` (same shape as `MtuSession`); `pub(crate) fn csv_line(timestamp: &str, a: &DnsAnswer) -> String`; log file `logs/dns/dnsmon_<now_file_str()>.csv`; `LOG_FILES` entry `("dns", &["dns_", "dnsmon_"])`; `AppConfig::dns_monitor_interval_s: f32` (default 5.0).

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn monitoring_csv_lines() {
    let ok = DnsAnswer { timestamp: String::new(), query: "google.fr".into(), rtype: "A".into(),
        server: "8.8.8.8".into(), records: vec!["1.2.3.4".into(), "v=spf1; a".into()],
        duration_ms: 17.66, error: None };
    assert_eq!(csv_line("T", &ok), "T;8.8.8.8;A;google.fr;OK;17.660;1.2.3.4, v=spf1, a");
    let timeout = DnsAnswer { error: Some("request timed out".into()), records: vec![], ..ok };
    assert_eq!(csv_line("T", &timeout), "T;8.8.8.8;A;google.fr;TIMEOUT;17.660;");
}
```

Header line: `timestamp;server;type;query;status;rtt_ms;answer`. Status is `OK`, `TIMEOUT` when the error says the request timed out (match hickory's timeout error, not the text, if it exposes one), otherwise `ERROR: <message>` with `;` replaced by `,` (no-records and NXDOMAIN included).

- [ ] **Step 2: Run it to see it fail** — `cargo test monitoring_csv_lines`, FAIL.

- [ ] **Step 3: Implement**

With `repeat: Some(every)`, the worker builds the resolvers once, then loops over targets × servers until stopped, sleeping in ≤ 100 ms slices so Stop is quick, writing CSV lines (flushed per line) and sending `DnsEvent::Answer` as today; `DnsEvent::Done` when stopped. With `None`, behavior and text log unchanged. DNS tab: a "Monitor every [N] s" checkbox and interval, Run becomes Stop while monitoring; results table keeps only the last 500 answers while monitoring. `is_busy` stays true while monitoring.

- [ ] **Step 4: Run the tests and a live check** — `cargo test`; in the app, monitor `google.fr` every 1 s for 5 s, Stop; the `dnsmon_*.csv` has a header and about 5 lines per server, Stop takes under 1 s.

- [ ] **Step 5: Commit** — `DNS: add a monitoring mode that logs every answer to CSV`

---

### Task 3: Zip export and import

**Files:**
- Modify: `Cargo.toml` (`zip`, default features off, `deflate` on, newest version that builds on 1.88), `src/main.rs` (`mod logzip;`), `src/util.rs`, `src/app/settings_tab.rs`
- Create: `src/logzip.rs`

**Interfaces:**
- Consumes: `AppConfig::station_name()` (Task 1), `util::is_our_log`.
- Produces:
  - `util::log_files(base: &str) -> Vec<(&'static str, PathBuf)>`: every file of every `LOG_FILES` subfolder that `is_our_log` accepts.
  - `#[derive(Serialize, Deserialize, Clone)] pub struct StationInfo { pub id: String, pub hostname: String, pub os: String, pub utc_offset: String /* "+01:00" */, pub version: String, pub exported_utc: String /* RFC 3339 */ }` and `StationInfo::this_pc(cfg: &AppConfig) -> StationInfo`. No IANA zone name (it would need a new dependency; the offset is what old logs need).
  - `pub fn export_zip(log_dir: &str, dest: &Path, station: &StationInfo) -> Result<usize, String>` (number of log files written; entries at `<sub>/<file name>`, plus `station.json`).
  - `pub struct ImportedZip { pub station: StationInfo, pub files: Vec<(String /* sub */, String /* file name */, String /* content */)>, pub digest: [u8; 32] }`; `pub fn read_zip(path: &Path) -> Result<ImportedZip, String>` (digest = SHA-256 of the zip bytes with `ring`, used to refuse the same zip twice).
  - `pub fn default_file_name(station: &StationInfo, now: chrono::DateTime<chrono::Utc>) -> String` → `rustytools-logs-<sanitized id>-<YYYYMMDDTHHMMZ>.zip`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn export_then_import_round_trips() {
    // temp log dir with ping/ping_x.csv, dns/dnsmon_y.csv and a foreign notes.txt
    let n = export_zip(dir, &zip_path, &station).unwrap();
    assert_eq!(n, 2);
    let back = read_zip(&zip_path).unwrap();
    assert_eq!(back.station.id, "Salon");
    assert_eq!(back.files.len(), 2);                 // notes.txt not exported
    assert!(back.files.iter().any(|(s, n, c)| s == "ping" && n == "ping_x.csv" && c.starts_with("timestamp;")));
}

#[test]
fn foreign_or_broken_zips_are_refused() {
    assert!(read_zip(&zip_without_station_json).unwrap_err().contains("not a RustyTools export"));
    assert!(read_zip(&random_bytes_file).is_err());
    assert!(read_zip(&zip_declaring_3_gb).unwrap_err().contains("too large"));
}

#[test]
fn file_name_is_safe_and_utc() {
    let t = chrono::Utc.with_ymd_and_hms(2026, 12, 6, 15, 30, 0).unwrap();
    assert_eq!(default_file_name(&StationInfo { id: "PC/Salon".into(), ..s }, t),
               "rustytools-logs-PC_Salon-20261206T1530Z.zip");
}
```

The 2 GB cap counts bytes actually inflated while reading (do not trust declared sizes alone). Entries are read by name only; paths not of the form `<known sub>/<our log name>` are ignored. Non-UTF-8 content is decoded lossily.

- [ ] **Step 2: Run them to see them fail** — `cargo test logzip`, FAIL.

- [ ] **Step 3: Implement**, then the Settings button "📦 Export logs (zip)" next to "Open": `rfd` save dialog with `default_file_name`, then a message "N log files exported to <path>" or the error, in the existing `self.message`.

- [ ] **Step 4: Run the tests, `cargo +1.88 check`, and a live check** — export from Settings, open the zip in Explorer: subfolders plus `station.json`.

- [ ] **Step 5: Commit** — `Logs: export every log to a zip with a station file (#26)`

---

### Task 4: Parse every log into one store

**Files:**
- Create: `src/console.rs`, `src/console/parse.rs`
- Modify: `src/main.rs` (`mod console;`)

**Interfaces:**
- Consumes: `logzip::{ImportedZip, StationInfo}`, `util::log_files` (Task 3).
- Produces (in `console.rs`):

```rust
pub enum Tool { Ping, Trace, TraceDiscovery, Dns, DnsMonitor, Arp, Mtu, Packet, NetConfig, Speedtest }
pub enum Kind {
    Ok { rtt_us: u32 },            // ping, mtr hop, dns monitor
    Lost,                          // ping or mtr TIMEOUT / ERROR
    TooBig,
    DnsFail,
    Text,                          // a line of a text log
}
pub struct LogEvent {
    pub at_ms: i64,                // UTC, milliseconds since the epoch
    pub station: u16,
    pub tool: Tool,
    pub target: u32,               // interned: ping/mtr target, dns server ("" for text)
    pub hop: Option<u8>,           // mtr only; None for ping
    pub is_destination: bool,      // mtr: this hop is the target's address
    pub kind: Kind,
    pub approx_time: bool,
    pub text: Option<u32>,         // interned message (text logs and errors only)
}
pub struct Station { pub info: logzip::StationInfo, pub local: bool }
pub struct Store { pub stations: Vec<Station>, pub events: Vec<LogEvent> /* sorted by at_ms */, names: Vec<String> }
impl Store {
    pub fn name(&self, id: u32) -> &str;
    pub fn add_files(&mut self, station: Station, files: impl Iterator<Item = (String, String, String)>);
    pub fn load_local(log_dir: &str, station: logzip::StationInfo) -> Store;
}
pub enum Fallback { Local, Offset(chrono::FixedOffset) }
```

- Produces (in `parse.rs`): `pub fn parse_time(s: &str, fallback: &Fallback) -> Option<(i64, bool)>` (ms since epoch, approximate).

Parsing rules: file prefix picks the parser (`ping_`, `mtr_`, `discovery_`, `dns_`, `dnsmon_`, others text). CSV: skip the header and any line with the wrong field count or an unparsable time. `mtr_` lines: `is_destination` is true when the `ip` field equals the address the target resolves to in that file (the line with the highest hop that ever answered). Text logs: time inside the leading `[...]`; lines without one are appended to the previous event's text. Old timestamps (no offset) use the fallback: `Local` for local files, `Offset(station.utc_offset)` for imports; ambiguous or non-existent local times take the earlier instant; all flagged approximate. Interned names are shared across stations, so the same target text is the same id.

- [ ] **Step 1: Write the failing tests** (in `parse.rs` and `console.rs`)

```rust
#[test]
fn new_and_old_timestamps() {
    assert_eq!(parse_time("2026-12-06 15:30:04.123 +01:00", &Fallback::Local),
               Some((utc_ms(2026,12,6,14,30,4,123), false)));
    let paris_winter = Fallback::Offset(FixedOffset::east_opt(3600).unwrap());
    assert_eq!(parse_time("2026-12-06 15:30:04.123", &paris_winter),
               Some((utc_ms(2026,12,6,14,30,4,123), true)));
    assert_eq!(parse_time("garbage", &Fallback::Local), None);
}

#[test]
fn two_stations_in_different_zones_line_up() {
    // Station A at +01:00 and B at -05:00 log the same instant
    // "2026-12-06 15:30:04.000 +01:00" and "2026-12-06 09:30:04.000 -05:00": same at_ms.
}

#[test]
fn a_cut_line_is_skipped_not_the_file() {
    // ping csv: header, 2 good lines, "2026-12-06 15:3" and a line with \u{FFFD}, 1 good line
    // -> 3 events
}

#[test]
fn every_format_is_read() {
    // one sample file each: ping (OK/TIMEOUT/TOO_BIG/ERROR), mtr (hops 1..3, 3 = destination),
    // dnsmon (OK/TIMEOUT/ERROR), dns text log with a continuation line, discovery text log
    // -> expected Kind / Tool / hop / is_destination per event, events sorted by at_ms
}

#[test]
fn missing_log_folder_is_an_empty_store() {
    assert!(Store::load_local("Z:/no/such/dir", station).events.is_empty());
}
```

On the DST case (Review Focus 4): add to `new_and_old_timestamps` a `Fallback::Local` check only where the test can control the zone; otherwise test the ambiguous-time branch through a helper `fn resolve_local(r: chrono::LocalResult<DateTime<Tz>>) -> Option<(DateTime<Tz>, bool)>` with a hand-built `LocalResult::Ambiguous(a, b)` → `(a, true)` and `LocalResult::None` → the caller shifts by one hour forward and flags approximate.

- [ ] **Step 2: Run them to see them fail** — `cargo test console`, FAIL.
- [ ] **Step 3: Implement** per the rules above.
- [ ] **Step 4: Run the tests**, plus an ignored test `real_local_logs` that loads the real log folder and prints the event count and time per 100k events (`cargo test -- --ignored real_local_logs --nocapture`): loading a week of 5 pings (~3 M lines) should take a few seconds in release.
- [ ] **Step 5: Commit** — `Console: parse every log format into one UTC timeline`

---

### Task 5: Incidents

**Files:**
- Create: `src/console/incidents.rs`
- Modify: `src/traceroute.rs` (receives `pub fn carried_loss`), `src/app/trace_tab.rs` (uses it; its tests move with it), `src/settings.rs`

**Interfaces:**
- Consumes: `Store`, `LogEvent`, `Kind` (Task 4).
- Produces:

```rust
pub struct Thresholds { pub window_ms: i64, pub spike_factor: f64, pub spike_min_ms: f64 }  // 2000, 3.0, 50.0
pub enum Problem { Loss, Dns, Latency }          // severity order
pub enum Scope { AllTargetsManyStations, AllTargetsOneStation, SameTargetManyStations, SomeTargetsOneStation }
pub struct Incident {
    pub start_ms: i64, pub end_ms: i64,
    pub scope: Scope, pub problem: Problem,      // most severe problem present
    pub stations: Vec<u16>, pub targets: Vec<u32>, pub dns_servers: Vec<u32>,
    pub origin_hop: Option<(u32 /* target */, u8 /* hop */)>,
    pub explanation: String,
}
pub fn incidents(store: &Store, visible: &[bool] /* per station */, from_ms: i64, to_ms: i64, t: &Thresholds) -> Vec<Incident>;
```

`AppConfig` gains `console_window_s: f32` (2.0), `console_spike_factor: f32` (3.0), `console_spike_min_ms: f32` (50.0).

Rules (the tests pin them):
- Problem events: ping `Lost`; mtr `Lost` on the destination hop (counts as a loss of that target); `DnsFail`; latency spikes. A spike is an `Ok` ping or mtr-destination sample whose RTT is > `spike_factor` × the median of the same station+target `Ok` samples in the previous 60 s, and ≥ `spike_min_ms` above it, with at least 5 samples in that minute. `TooBig` is never a problem.
- Grouping: sort problem events by time; start a new incident when the next one is more than `window_ms` after the previous one.
- Monitored targets of a station at the incident start: ping/mtr targets with a sample at or before the start and at or after it (whole store, not only the period).
- Scope: a station "has all targets" when it monitors ≥ 2 targets and every one of them has a loss or spike in the incident. Two or more such stations → `AllTargetsManyStations`; one → `AllTargetsOneStation`; else a target (or DNS server) hit from ≥ 2 stations → `SameTargetManyStations`; else `SomeTargetsOneStation`.
- Order: scope, then problem, then longer first, then earlier first.
- Origin hop: for an incident with mtr losses on a target, per-hop loss % over the incident span, `traceroute::carried_loss`; the origin is the lowest hop whose carried loss is > 0.
- Explanation, built from scope and problem (texts are the builder's within this meaning): shared outage (box or provider); problem on <station> (Wi-Fi, cable, card); path to or server <target>; isolated. DNS-only incidents: "DNS fails while pings pass" when every DNS server of that station failed, else "DNS server <s> fails, others answer". A loss incident with DNS failures says so too. With an origin hop: "loss starts at hop <n>".

- [ ] **Step 1: Write the failing tests** (built on small hand-made `Store`s through `Store::add_files` with CSV text)

```rust
#[test] fn loss_on_every_target_of_two_stations_is_a_shared_outage()   // scope AllTargetsManyStations
#[test] fn loss_on_every_target_of_one_station_only()                  // AllTargetsOneStation, names the station
#[test] fn same_target_lost_from_two_stations()                        // SameTargetManyStations
#[test] fn one_target_on_one_station_is_isolated()                     // SomeTargetsOneStation
#[test] fn a_single_monitored_target_is_never_every_target()           // Review Focus 5
#[test] fn clock_skew_under_the_window_still_groups() {
    // A loses at 15:30:04.000, B at 15:30:05.400 -> one incident; B at 15:30:06.500 -> two.
}
#[test] fn spike_needs_both_thresholds() {
    // 60 samples at 10 ms then 35 ms -> no spike (< 50 ms above); then 80 ms -> spike;
    // 60 samples at 100 ms then 250 ms -> no spike (< 3x)
}
#[test] fn dns_failing_while_pings_pass()                              // problem Dns, explanation says DNS
#[test] fn too_big_is_not_a_problem()
#[test] fn loss_carried_from_hop_3_names_hop_3() {
    // mtr: hops 1-2 fine, hops 3..5 (5 = destination) lose -> origin_hop = Some((t, 3));
    // hop 2 alone losing (rate limit) with destination fine -> no incident.
}
#[test] fn incidents_are_ordered_by_scope_then_problem_then_duration()
```

- [ ] **Step 2: Run them to see them fail** — `cargo test incidents`, FAIL.
- [ ] **Step 3: Implement.** Median: keep a per-station-target window of the last 60 s of RTTs and sort a copy per sample (`shortcut: O(n·w log w), fine at 1 sample/s; use a two-heap median if loading gets slow`).
- [ ] **Step 4: Run the tests** — `cargo test`, all pass (including the moved `carried_loss` tests).
- [ ] **Step 5: Commit** — `Console: group and classify incidents across stations`

---

### Task 6: Console tab: loading, stations, period, timeline

**Files:**
- Create: `src/app/console_tab.rs`
- Modify: `src/app.rs` (`Tab::Console`, nav entry `(Tab::Console, "🧾", "Console")` in the tools list, `Event::Console(console::LoadEvent)` routed to the tab), `src/console.rs`

**Interfaces:**
- Consumes: `Store::load_local`, `Store::add_files`, `logzip::read_zip`, `StationInfo::this_pc`, `incidents` (not drawn yet).
- Produces: `pub enum LoadEvent { Progress(String), Loaded(Box<Store>), Imported(Result<Box<logzip::ImportedZip>, String>) }`; `pub struct Period { pub from_ms: i64, pub to_ms: i64 }`; `pub fn preset(last_event_ms: i64, span: Duration) -> Period`; `pub fn around(at_ms: i64, margin: Duration) -> Period`.

Behavior:
- Opening the tab the first time, and Reload, load local logs in a thread (progress line shown); imports are kept and re-added to the new store. "Import zip" uses `rfd` then `read_zip` in a thread. Duplicate digest → "This zip is already loaded". Station ID clash → " (2)", " (3)" appended.
- Station bar: one checkbox per station, this PC first ("<id> (this PC)"), approximate-time stations marked "⚠ approximate time" with a hover explaining old logs.
- Period bar: presets 15 min, 1 h, 6 h, 24 h, All (from the last loaded event), custom from/to (`YYYY-MM-DD HH:MM:SS` text fields, local time of this PC, red when unparsable), "Around [HH:MM(:SS)] ± [N] min" (date = that of the last loaded event).
- Timeline: `ScrollArea::show_rows` over the filtered events; columns time (this PC's local time; hover: UTC and the origin station's local time from its `utc_offset`), station, tool, target, message (built from `Kind` for CSV events, from `text` otherwise). Filters: station (bar), tool, target, "problems only".
- Empty result: "No logs in this period."

- [ ] **Step 1: Write the failing tests** (in `console.rs`)

```rust
#[test]
fn presets_count_back_from_the_last_event() {
    assert_eq!(preset(10_000_000, Duration::from_secs(3600)), Period { from_ms: 10_000_000 - 3_600_000, to_ms: 10_000_000 });
}
#[test]
fn around_is_symmetric() {
    assert_eq!(around(1_000_000, Duration::from_secs(300)), Period { from_ms: 700_000, to_ms: 1_300_000 });
}
```

- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the helpers, then the tab.
- [ ] **Step 4: Check in the app** — `cargo test`; run the app (by its PID, not touching other instances), open Console: local logs appear; import a zip exported in Task 3: a second station appears; "Around" a known time shows the matching lines; scrolling 1 M rows stays smooth.
- [ ] **Step 5: Commit** — `Console: load local logs and imported zips, timeline with period and filters (#14)`

---

### Task 7: Console tab: incidents and graphs

**Files:**
- Modify: `src/app/console_tab.rs`, `src/app/settings_tab.rs` (console thresholds), `README.md`

**Interfaces:**
- Consumes: `incidents`, `Thresholds` (Task 5), the tab state (Task 6).

Behavior:
- Incidents list at the top (most severe first, as returned), each row: severity mark (▲ scopes 1–2, ■ scope 3, · scope 4), start time, duration, what was hit, explanation. Recomputed only when the store, visible stations, period or thresholds change. Clicking a row sets the period to `around(start, max(5 min, duration))`.
- Graphs (`egui_plot`, same style as the Ping tab): one latency line per station × target over the period, losses as red points at the top of the plot. More than 2000 samples on a line: bucket into 2000 and keep each bucket's max RTT (so spikes stay visible). Shows only ping and mtr destination samples.
- Settings: a "Console" group with grouping window (s), spike factor (×), spike minimum (ms).
- Export button "📦 Export logs (zip)" in the Console top bar, same action as Settings.
- README: a Console section (what it shows, importing another PC's zip) and the export button in the Logs bullet.

- [ ] **Step 1: Write the failing test** for the bucketing helper `fn downsample(points: &[[f64; 2]], max: usize) -> Vec<[f64; 2]>`:

```rust
#[test]
fn downsampling_keeps_spikes() {
    let mut pts: Vec<[f64; 2]> = (0..10_000).map(|i| [i as f64, 10.0]).collect();
    pts[4321][1] = 500.0;
    let out = downsample(&pts, 2000);
    assert_eq!(out.len(), 2000);
    assert!(out.iter().any(|p| p[1] == 500.0));
    assert_eq!(downsample(&pts[..100], 2000).len(), 100);
}
```

- [ ] **Step 2: Run it to see it fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Check in the app** — with two pings running, block one target (e.g. a firewall rule the user sets, or ping an unreachable address alongside a reachable one) and confirm the incident list shows "one target, one station"; click it: graph and timeline jump to it.
- [ ] **Step 5: Commit** — `Console: classified incidents and latency graphs`

---

## Self-review notes

- Spec coverage: timestamps and station ID (T1), DNS monitoring (T2), export and import (T3), loading and parsing (T4), incidents including DNS and traceroute rules (T5), station bar, period selector, timeline (T6), incidents UI, graphs, thresholds, console export button, README (T7). Calls marked in the spec (monitored targets, ≥ 2 targets for "every target", " (2)" clash suffix, duplicate zip, 2 GB cap) are in T3, T5, T6.
- Deviation, stated: `station.json` carries the UTC offset but no IANA zone name (the spec said "if known"; knowing it needs a new dependency).
