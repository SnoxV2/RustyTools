# Speedtest Page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Speedtest page that measures internet download, upload and latency with Cloudflare (HTTP, default) or an iperf3 server (Auto FR list or custom `host:port`).

**Architecture:** `src/speedtest.rs` holds the shared types, the phase runner (stream threads + 250 ms sampler) and `start()`; `src/speedtest/iperf.rs` is the iperf3 client protocol; `src/speedtest/cloudflare.rs` the HTTP client. The page `src/app/speedtest_tab.rs` follows `src/app/mtu_tab.rs`. Events flow on the app's `Event` channel, like every other tool.

**Tech Stack:** Rust 1.88+, std threads, eframe/egui 0.31, egui_plot 0.31, new: `ureq` 3 with rustls.

**Spec:** `docs/superpowers/specs/2026-11-30-speedtest-design.md`

## Global Constraints

- MSRV 1.88; `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` clean on Windows, macOS, Linux.
- Std threads only, no async code in the app.
- One new dependency: `ureq` with rustls, no OpenSSL, default features off.
- No source interface / source IP option for either method.
- New `AppConfig` fields, all under the existing `#[serde(default)]`: `speed_method` ("cloudflare" | "iperf3", default "cloudflare"), `speed_iperf_server` (default "" = Auto), `speed_streams` (default 4, range 1–16), `speed_duration_s` (default 10, per direction, range 5–30).
- A failed or stopped phase shows "—", never a partial number.
- Every socket and HTTP request has a connect and read timeout (5 s); the UI never blocks.
- Repo text in English.

## Review Focus

1. Custom server that does not resolve, has a bad port, or refuses the connection → clear error within ~5 s, no hang. Tests in Task 2.
2. Stop pressed mid-phase → all threads end within ~1 s, `Done` arrives, unfinished phases are `None`. Test in Task 4.
3. Server drops the connection mid-test (public servers do) → phase error, no panic, other phases unaffected. Test in Task 2.
4. Host name that resolves to several IPs (server pools) → control and data connections use the same resolved `SocketAddr`, or the cookie does not match. Pinned by `run_test` taking a `SocketAddr` (Task 2).
5. No internet / Cloudflare unreachable → error message in the result area within the timeouts. Manual check in Task 5 (unplug or block the network).

---

### Task 1: Shared core (types and math)

**Files:**
- Create: `src/speedtest.rs`
- Modify: `src/main.rs` (add `mod speedtest;` in alphabetical order)

**Interfaces:**
- Produces:
  - `pub enum Method { Cloudflare, Iperf3 { server: Option<String> } }` (`None` = Auto FR)
  - `pub struct SpeedParams { pub method: Method, pub streams: u8, pub duration: Duration }`
  - `#[derive(Clone, Copy, PartialEq)] pub enum Phase { Latency, Download, Upload }`
  - `#[derive(Clone, Copy)] pub struct Latency { pub median: Duration, pub jitter: Duration }`
  - `pub struct SpeedResult { pub server: String, pub latency: Option<Latency>, pub download_bps: Option<f64>, pub upload_bps: Option<f64> }`
  - `pub enum SpeedEvent { Status(String), Server(String), Sample { phase: Phase, t: f64, bps: f64 }, Done(Result<SpeedResult, String>) }`
  - `pub(crate) fn latency_stats(samples: &[Duration]) -> Option<Latency>`: median, jitter = mean of |consecutive differences|; `None` when empty.
  - `pub(crate) fn trimmed_bps(points: &[(f64, u64)], ramp_s: f64) -> Option<f64>`: `points` are (seconds since phase start, total bytes so far); bits per second between the last point at or before `ramp_s` and the final point; `None` if fewer than two usable points or zero elapsed time.
  - `pub(crate) const RAMP_S: f64 = 1.0;`

- [ ] **Step 1: Write the failing tests** in `src/speedtest.rs` `mod tests`:

```rust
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
    let pts = [(0.0, 0), (1.0, 500_000), (3.0, 25_500_000), (5.0, 50_500_000)];
    assert_eq!(trimmed_bps(&pts, RAMP_S), Some(100_000_000.0));
    assert_eq!(trimmed_bps(&[(0.0, 0)], RAMP_S), None);
}
```

- [ ] **Step 2: Run** `cargo test speedtest` → FAIL (functions missing).
- [ ] **Step 3: Implement** the types and the two functions above. Even sample count: median = lower middle value.
- [ ] **Step 4: Run** `cargo test speedtest` → PASS; `cargo clippy --all-targets -- -D warnings` may warn about unused items: add `#![allow(dead_code)]` at the top of the module for now, removed in Task 4.
- [ ] **Step 5: Commit** `Speedtest: shared types, latency and throughput math`.

---

### Task 2: iperf3 client

**Files:**
- Create: `src/speedtest/iperf.rs` (declared from `src/speedtest.rs` with `mod iperf;`)

**Interfaces:**
- Consumes: nothing from Task 1 but `RAMP_S`-free byte counting (the caller does the math).
- Produces:
  - `pub(super) const FR_SERVERS: &[(&str, u16, u16)]` = `("ping.online.net", 5200, 5209)`, `("iperf3.moji.fr", 5200, 5240)`, `("speedtest.milkywan.fr", 9200, 9240)`, `("paris.bbr.iperf.bytel.fr", 9200, 9240)`, in this order.
  - `pub(super) const DEFAULT_PORT: u16 = 5201;`
  - `pub(super) fn candidates(custom: Option<&str>) -> Result<Vec<(String, u16)>, String>`: custom `host` or `host:port` (also `[v6]:port`) → one entry; bad port → `Err`. `None` → for each FR host, 3 distinct random ports of its range (seed from `SystemTime` nanos, no new crate).
  - `pub(super) enum IperfError { Busy, Failed(String) }`
  - `pub(super) fn run_test(addr: SocketAddr, reverse: bool, streams: u8, duration: Duration, stop: &AtomicBool, counter: &AtomicU64) -> Result<u64, IperfError>`: runs one iperf3 TCP test; `counter` is increased live by bytes received (reverse) or sent; returns the bytes for the result: received by the client when `reverse`, else the sum of `bytes` in the server's results JSON `streams`.
  - `pub(super) fn connect_times(addr: SocketAddr, n: usize) -> Vec<Duration>`: TCP connect durations, failed connects skipped. Connect only, close at once (does not count as a test on the server).
  - `#[cfg(test)] pub(super) mod fake_server` with `pub fn spawn(busy: bool, drop_after_start: bool) -> SocketAddr`: a localhost thread playing the server side for one test.

Protocol (client side, esnet `iperf_api.c`): cookie = 36 random `[a-z0-9]` + NUL (37 bytes) on control and on each data connection. State = one `i8`. Codes: TEST_START 1, TEST_RUNNING 2, TEST_END 4, PARAM_EXCHANGE 9, CREATE_STREAMS 10, EXCHANGE_RESULTS 13, DISPLAY_RESULTS 14, IPERF_DONE 16, SERVER_ERROR −2 (followed by two big-endian `i32`: iperf errno, system errno), ACCESS_DENIED −1 → `Busy`. JSON messages = big-endian `u32` length + body. Params: `{"tcp":true,"omit":0,"time":<secs>,"num":0,"blockcount":0,"parallel":<n>,"len":131072,"pacing_timer":1000,"client_version":"3.17"}` plus `"reverse":true` for download. Client results: `{"cpu_util_total":0,"cpu_util_user":0,"cpu_util_system":0,"sender_has_retransmits":-1,"streams":[{"id":<id>,"bytes":<n>,"retransmits":-1,"jitter":0,"errors":0,"packets":0,"start_time":0,"end_time":<secs>}]}` with stream ids numbered like esnet's `iperf_add_stream` (check the source: the server rejects unknown ids). Data threads stop at the deadline or on `stop`; then send TEST_END. Timeouts: connect 5 s, control reads 5 s past the deadline.

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn custom_server_parsing() {
    assert_eq!(candidates(Some("10.0.0.5")).unwrap(), vec![("10.0.0.5".into(), 5201)]);
    assert_eq!(candidates(Some("srv.lan:5300")).unwrap(), vec![("srv.lan".into(), 5300)]);
    assert_eq!(candidates(Some("[::1]:5202")).unwrap(), vec![("::1".into(), 5202)]);
    assert!(candidates(Some("srv.lan:notaport")).is_err());
    let auto = candidates(None).unwrap();
    assert_eq!(auto.len(), 12);
    assert!(auto.iter().all(|(h, p)| FR_SERVERS.iter().any(|(fh, lo, hi)| fh == h && (lo..=hi).contains(&p))));
}
#[test] fn upload_reports_the_servers_byte_count() { /* fake_server::spawn(false,false); run_test(.., reverse=false, 2 streams, 2 s) → Ok(n) where n == bytes the fake server read; counter > 0 */ }
#[test] fn download_counts_received_bytes() { /* reverse=true → Ok(n), n > 0, n == counter */ }
#[test] fn a_busy_server_is_reported_as_busy() { /* spawn(true,false) → Err(Busy) */ }
#[test] fn a_dropped_connection_is_an_error_not_a_hang() { /* spawn(false,true) → Err(Failed(_)) within 8 s */ }
#[test] fn a_closed_port_fails_fast() { /* bind then drop a listener, run_test on its addr → Err(Failed(_)) in < 6 s */ }
```

- [ ] **Step 2: Run** `cargo test iperf` → FAIL.
- [ ] **Step 3: Implement** `candidates`, `run_test`, `connect_times`, `fake_server`.
- [ ] **Step 4: Run** `cargo test iperf` → PASS, clippy clean.
- [ ] **Step 5: Real-server check** with a throwaway test marked `#[ignore]` (keep it, `cargo test -- --ignored real_iperf` documents it): run upload then download against the first non-busy Auto candidate; both `Ok` with plausible bytes. Fix stream ids or JSON if the server answers SERVER_ERROR.
- [ ] **Step 6: Commit** `Speedtest: iperf3 client`.

---

### Task 3: Cloudflare client

**Files:**
- Create: `src/speedtest/cloudflare.rs` (`mod cloudflare;` in `src/speedtest.rs`)
- Modify: `Cargo.toml` (`cargo add ureq@3 --no-default-features --features rustls`; confirm it builds with `rust-version = 1.88`)

**Interfaces:**
- Produces:
  - `pub(super) fn agent() -> ureq::Agent`: connect timeout 5 s, per-request read timeout 5 s (no overall timeout: big downloads run until the deadline).
  - `pub(super) fn latency_samples(agent: &ureq::Agent, n: usize, stop: &AtomicBool) -> Result<Vec<Duration>, String>`: `GET https://speed.cloudflare.com/__down?bytes=0`, elapsed minus `server-timing` duration when present. First request (TLS setup) not counted.
  - `pub(super) fn parse_server_timing(header: &str) -> Option<Duration>`: reads `dur=` from `cfRequestDuration;dur=12.3`.
  - `pub(super) fn download(agent: &ureq::Agent, deadline: Instant, stop: &AtomicBool, counter: &AtomicU64) -> Result<(), String>`: repeat `GET __down?bytes=25000000`, read in 64 KiB chunks adding to `counter`, until deadline/stop.
  - `pub(super) fn upload(agent: &ureq::Agent, deadline: Instant, stop: &AtomicBool, counter: &AtomicU64) -> Result<(), String>`: repeat `POST __up` with a 10 MB body from a counting `Read` that ends early at deadline/stop.
  - `pub(super) const SERVER: &str = "speed.cloudflare.com";`

- [ ] **Step 1: Write the failing test:**

```rust
#[test] fn server_timing_duration() {
    assert_eq!(parse_server_timing("cfRequestDuration;dur=12.5"), Some(Duration::from_micros(12_500)));
    assert_eq!(parse_server_timing("cfL4;desc=\"?proto=TCP\", cfRequestDuration;dur=3"), Some(Duration::from_millis(3)));
    assert_eq!(parse_server_timing("nothing"), None);
}
```

- [ ] **Step 2: Run** `cargo test server_timing` → FAIL.
- [ ] **Step 3: Implement** the functions above.
- [ ] **Step 4: Run** `cargo test server_timing` → PASS; add an `#[ignore]` test `real_cloudflare` running 2 s of download and upload with 2 threads, both counters > 0; run it once with `--ignored`.
- [ ] **Step 5: Commit** `Speedtest: Cloudflare HTTP client`.

---

### Task 4: Orchestration, settings and CSV log

**Files:**
- Modify: `src/speedtest.rs` (remove `#![allow(dead_code)]`)
- Modify: `src/settings.rs` (four fields from Global Constraints, defaults in `Default`)
- Modify: `src/app.rs` (`Event::Speed(crate::speedtest::SpeedEvent)` only; the page comes in Task 5)

**Interfaces:**
- Consumes: Task 1 types and math, Task 2 `candidates`/`run_test`/`connect_times`, Task 3 functions.
- Produces:
  - `pub struct SpeedSession { stop: Arc<AtomicBool>, handle: JoinHandle<()>, pub log_file: PathBuf }` with `stop(&self)` and `is_running(&self) -> bool`, as `MtuSession`.
  - `pub fn start(params: SpeedParams, log_dir: &str, tx: Sender<Event>) -> Result<SpeedSession, String>`: validates `streams` 1–16 and `duration` 5–30 s; CSV in `logs/speedtest/speedtest_<now_file_str>.csv`, header `timestamp;method;server;download_mbps;upload_mbps;latency_ms;jitter_ms`, one line per finished test (empty field for a `None`); thread runs latency → download → upload and sends `Done`.
  - Private `fn run_phase(phase, streams, duration, stop, tx, work: impl Fn(Instant, &AtomicU64) -> Result<_, _> + Sync) -> Option<f64>` with `std::thread::scope`: spawns `streams` workers sharing one `AtomicU64`, samples it every 250 ms, sends `Sample { phase, t, bps }` (bps over the last 250 ms) and keeps `(t, total)` points for `trimmed_bps`. Returns `None` when stopped or when every worker failed.
  - Latency: Cloudflare = `latency_stats(latency_samples(agent, 20, stop))`; iperf3 = `latency_stats(connect_times(addr, 5))` on the address chosen below, measured before the download.
  - iperf3 flow: try `candidates` in order (resolve each with `util::resolve_host` to one `SocketAddr`) until `run_test(reverse=true)` is not `Busy`; send `Server("host:port")`; upload on the same address, on `Busy` retry the other candidate ports of the same host. All busy → `Err("All Auto (FR) iperf3 servers are busy. Try again later or use Cloudflare.")`. iperf3 upload result = bytes from `run_test` over the elapsed time (server-side count, no ramp trim); live graph from `counter`.
  - Errors: if latency and both phases all fail, `Done(Err(first error))`; otherwise `Done(Ok)` with `None` for the failed parts and a `Status` line naming the failure.

- [ ] **Step 1: Write the failing tests** (use `iperf::fake_server`, `Method::Iperf3 { server: Some(addr.to_string()) }`, streams 2; `duration` validation bypassed with a `#[cfg(test)]` minimum of 1 s, or a private `start_inner` taking any duration):

```rust
#[test] fn a_full_iperf_test_reports_both_directions() { /* Done(Ok(r)): r.download_bps.is_some() && r.upload_bps.is_some() && r.latency.is_some(); CSV has 2 lines */ }
#[test] fn stop_ends_the_test_quickly_with_no_partial_numbers() { /* start 30 s, stop after 300 ms, Done within 2 s, download_bps == None */ }
#[test] fn bad_settings_are_refused() { /* streams 0 or 17 → Err; duration 4 s or 31 s → Err */ }
#[test] fn old_configs_get_speedtest_defaults() { /* serde_json::from_str::<AppConfig>("{}") → speed_method "cloudflare", streams 4, duration 10, server "" */ }
```

(The fake server must accept two tests in a row for the first test: let `spawn` take a count, or spawn two and note it.)

- [ ] **Step 2: Run** `cargo test speedtest` → FAIL.
- [ ] **Step 3: Implement** `start`, `run_phase`, the two method flows, settings fields, `Event::Speed` (with `Event::Speed(_) => {}` in the dispatch until Task 5).
- [ ] **Step 4: Run** `cargo test` (all) → PASS; clippy clean.
- [ ] **Step 5: Commit** `Speedtest: test runner, settings, CSV log`.

---

### Task 5: Page, navigation, README

**Files:**
- Create: `src/app/speedtest_tab.rs`
- Modify: `src/app.rs` (`mod speedtest_tab;`, `Tab::Speed`, nav entry `(Tab::Speed, "🚀", "Speedtest")` right after MTU test, field + `Default`, dispatch `Event::Speed(ev) => self.speed.on_event(ev)`, include in the any-running check, `Tab::Speed => self.speed.ui(ctx, shared)`)
- Modify: `README.md` (one table row after MTU test: `| 🚀 **Speedtest** | Download, upload and latency through Cloudflare, or an iperf3 server (public French servers or your own). |`)

**Interfaces:**
- Consumes: `speedtest::{start, SpeedParams, Method, SpeedEvent, SpeedResult, SpeedSession, Phase, Latency}`, app helpers `run_button`, `error_label`, `log_files_ui`, `Shared::delete_logs_ui(ui, "speedtest", ..)`, `theme::card_frame`, `big_value` style from `mtu_tab.rs` (copy the 10-line helper, it formats a different unit).
- Produces: `pub(super) struct SpeedTab` with `is_running`, `on_event`, `ui`, as `MtuTab`.

Page (spec sketch): side panel with heading, one-line description, radio Cloudflare / iperf3, iperf3 server text field (hint `Auto (French public servers) — or host:port`, enabled only for iperf3), `Parallel streams` DragValue 1–16, `Duration per direction (s)` DragValue 5–30, Start/Stop, Clear results, delete logs, log file. Central: phase + spinner while running, result card with three big values (↓ Mbit/s, ↑ Mbit/s, latency `x.x ms ±y.y`), "—" for `None`, server name under it; live `egui_plot` line (download and upload as two series, Mbit/s over seconds); history `Grid` (time, method, server, ↓, ↑, latency) of this session, newest first. Mbit/s: `bps / 1e6`, no decimals at ≥ 100, one decimal below.

- [ ] **Step 1: Implement** the page and wiring.
- [ ] **Step 2: Run** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` → all clean.
- [ ] **Step 3: Manual check** in the release build: one Cloudflare test and one Auto (FR) iperf3 test finish with three values each; Stop mid-download shows "—"; a custom server `127.0.0.1:1` errors within ~5 s; with the network off, Cloudflare shows an error (Review Focus 5); page fits at the minimum window size 640×540 (side panel) and at the default 1440×720.
- [ ] **Step 4: Commit** `Speedtest page`.
