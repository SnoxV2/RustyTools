# Speedtest page — design

## Intent

Measure the download and upload speed of the internet connection from
RustyTools, the way speedtest.net does. The user asked for iperf first, then
chose to offer both iperf3 and an HTTP test.

## Goals

- New page **Speedtest** in the DIAGNOSTICS group, right after MTU test.
- Two methods, picked with a radio button:
  - **Cloudflare (HTTP)**, the default. No setup, always available.
  - **iperf3**: "Auto (FR)" tries public French servers until one is free,
    or a custom `host:port` (also works with the user's own `iperf3 -s`).
- One test runs idle latency, then download, then upload. Stop works at any
  time.
- Results: download and upload in Mbit/s, latency (median) and jitter, a live
  throughput graph, a history table for the session, and a CSV log like the
  other tools.

## Non-goals

- No source interface or source IP choice (the Advanced section), for either
  method. The user said so.
- No iperf3 server mode, no UDP, no bufferbloat or loaded-latency test.
- No server-side results for download: the client counts what it receives.

## Anti-goals

- A result that looks precise but is wrong. If a phase fails or is stopped,
  show "—" for it, never a partial number as if it were complete.
- Freezing the UI. All network work runs on a background thread, like the
  other tools.

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | iperf3 client written in the app | No new dependency, but public servers accept one test at a time ("busy"). |
| B | HTTP test on Cloudflare | Always available, but adds an HTTP client (ureq + rustls) and is not iperf. |
| C | **Both (chosen)** | Cloudflare by default for reliability, iperf3 for those who want it or have their own server. About twice the work of A. |

Rust iperf3 crates were rejected: iperf3-rs wraps the C library (hard to
build on Windows), riperf3 is mainly a CLI on tokio, rperf3-rs is not shown
to talk to real iperf3 servers.

## Constraints

- Same structure as the other tools: `src/speedtest.rs` (measurement, no UI)
  and `src/app/speedtest_tab.rs` (page), a `start(params, log_dir, tx) ->
  Result<Session, String>` with an `Arc<AtomicBool>` stop flag, events sent on
  the app's `Event` channel (`Event::Speed(SpeedEvent)`). Model: `src/mtu.rs`
  and `src/app/mtu_tab.rs`.
- Settings in `AppConfig` with `#[serde(default)]` so old config files load:
  `speed_method` ("cloudflare" | "iperf3"), `speed_iperf_server` (empty =
  Auto), `speed_streams` (default 4, 1–16), `speed_duration_s` (default 10,
  per direction, 5–30).
- Std threads only (no async code), MSRV 1.88, clippy `-D warnings` clean on
  the three OSes.
- One new dependency: `ureq` with rustls (no OpenSSL, so Linux and macOS
  builds stay simple). Expected exe growth about 1–2 MB.

## Cloudflare method

- Endpoints: `GET https://speed.cloudflare.com/__down?bytes=N` and
  `POST https://speed.cloudflare.com/__up` with N bytes.
- Latency: about 20 `__down?bytes=0` requests on a kept-alive connection;
  report the median and the jitter (mean difference between consecutive
  samples). Cloudflare's `server-timing` header gives its own processing
  time; subtract it when present.
- Download and upload: `speed_streams` threads, each repeating requests (for
  example 25 MB down, 10 MB up) until the duration ends. Count bytes as they
  are read (download) or as the request body is consumed (upload). Speed =
  bytes over the measured time, ignoring the first second (TCP ramp-up).

## iperf3 method

Client side of the iperf3 control protocol (TCP, as in esnet `iperf_api.c`):

1. Open the control connection, send the 37-byte cookie (36 random
   alphanumeric characters + NUL).
2. Read one signed state byte. `-1` ACCESS_DENIED means busy: try the next
   port or server. `-2` SERVER_ERROR: report it.
3. On PARAM_EXCHANGE (9): send a 4-byte big-endian length + JSON parameters:
   `tcp`, `time`, `parallel`, `len` (128 KiB), `reverse` (true for download),
   `omit` 0, `client_version`.
4. On CREATE_STREAMS (10): open `parallel` data connections to the same
   host and port, each sends the cookie.
5. TEST_START (1), TEST_RUNNING (2): send data (upload) or read it (download).
6. After the duration, send TEST_END (4). On EXCHANGE_RESULTS (13) send the
   client results JSON (length-prefixed, one `streams` entry per stream),
   then read the server's results JSON. On DISPLAY_RESULTS (14) send
   IPERF_DONE (16) and close.

- Download = bytes the client received. Upload = bytes the server reports
  received (the client's sent count includes data still in buffers).
- Download and upload are two separate iperf3 runs on the same server.
- Latency for iperf3 = the TCP connect time to the server, median of a few
  connects, so the page shows a latency for both methods.
- Every socket gets connect and read timeouts, so a silent server cannot
  hang the test.

**Auto (FR)** server list, tried in this order, ports in random order within
each range, at most a few ports per host before moving on (source:
iperf.fr, 10/2026):

| Host | Ports |
|---|---|
| ping.online.net (Scaleway) | 5200–5209 |
| iperf3.moji.fr (Moji) | 5200–5240 |
| speedtest.milkywan.fr (MilkyWan) | 9200–9240 |
| paris.bbr.iperf.bytel.fr (Bouygues) | 9200–9240 |

The page shows which server and port answered. If all are busy, say so
plainly and suggest Cloudflare.

## Page

```
┌ Speedtest ──────────────┐  Result
│ Method                  │   ↓ Download     ↑ Upload      Latency
│ (•) Cloudflare (HTTP)   │   842 Mbit/s     231 Mbit/s    9.1 ms ±0.8
│ ( ) iperf3              │
│   Server: [Auto (FR) ▾] │  Live throughput
│   or [host:port      ]  │   (egui_plot, Mbit/s over time)
│ Parallel streams: [4]   │
│ Duration/dir (s): [10]  │  History
│ [▶ Start]               │   Time  Method  Server  ↓  ↑  Latency
└─────────────────────────┘
```

- The current phase is shown while running (Latency… / Download… / Upload…).
- Errors (server busy, DNS failure, timeout) show in the result area in the
  DANGER color, as on other pages.
- CSV log in `logs/speedtest/`: one line per finished test (time, method,
  server, down, up, latency, jitter).

## Testing

- iperf3: a unit test with a fake server thread on localhost that plays the
  server side (cookie, states, results) for one upload and one download run,
  and checks the measured bytes and the clean shutdown. Also a test for the
  busy (-1) answer moving to the next server.
- Cloudflare: no network in CI; test the latency and jitter math and the
  ramp-up trimming on fixed samples.
- Manual check in the real app against Cloudflare and Auto (FR).

## Left to the builder

- Exact request sizes, number of latency samples, and ports tried per host.
- Graph sampling rate (about 4 points per second is enough).
- README: one line in the features table and the page in "Good to know" if
  something needs saying.
