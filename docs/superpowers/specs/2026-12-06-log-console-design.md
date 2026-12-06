# Log export and correlation console (#26, #14)

## Why

When the connection drops, the question is where: this PC, the box, the
provider, or one destination. The answer is in the logs, but only when they
are read together: two targets losing a ping at the same second point to a
shared link; one target losing it while the other answers points to that
target's path. The same holds across machines: if two PCs on the same network
lose everything at once, the problem is upstream of both; if only one does,
it is that PC (Wi-Fi, cable, card).

Today each tool writes its own files and nothing reads them together, logs
from another PC cannot be brought in, and the timestamps carry no time zone,
so two machines cannot be lined up.

## Goals

1. Every log line carries its time with its UTC offset.
2. Each PC has a station ID (shown in exports and in the console).
3. DNS gets a monitoring mode, so DNS failures are logged continuously like
   pings and can be correlated.
4. An export button writes all logs into one zip (#26).
5. A new Console tab (#14) loads this PC's logs and zips imported from other
   PCs, then shows, top to bottom: classified incidents, graphs, the raw
   timeline. A period selector filters all three.

Delivered in this order (1+2, 3, 4, 5); each step is usable on its own.

## Non-goals

- No live link between two RustyTools instances: other PCs' logs arrive only
  as an exported zip.
- No live feed into the console: it reads the log files, with a Reload button.
- No database: the files stay the only source.
- No choice of period at export: the zip holds every log.
- Imported zips are not kept on disk.

## Anti-goals (a failure even if it works)

- False correlations or false "simultaneous" events because two machines are
  in different time zones, or because of the repeated hour at the DST change.
- An incident list that drowns the real outage: the most significant events
  must come first.
- Touching files in the log folder that RustyTools did not write (the folder
  is user-chosen and may be Documents).
- Leaving copies of imported logs behind.

## Constraints

- Rust MSRV 1.88, eframe/egui 0.31, `egui_plot` 0.31 (already used by Ping and
  Speedtest), std threads. A background thread that sends an event must call
  `ctx.request_repaint()`.
- Windows, macOS, Linux; no admin rights.
- Log files are CSV with `;` (ping: `timestamp;target;ip;seq;status;rtt_ms;jitter_ms`,
  traceroute `mtr_*`: `timestamp;target;hop;ip;seq;status;rtt_ms`) or text with
  `[timestamp] ...` lines (dns, packet, traceroute `discovery_*`, arp, mtu,
  netconfig, speedtest). Status values: `OK`, `TIMEOUT`, `TOO_BIG`,
  `ERROR: ...`. The known files are listed in `util::LOG_FILES`.
- `util::now_str()` is used both in log files and in on-screen events (19
  call sites).

## Approaches considered

- **A. Re-read the log files (chosen).** On opening the console, on Reload
  and on import, a background thread parses every log into one in-memory list
  of events sorted by UTC; incidents, graphs and the timeline are computed from
  it. Files stay the only source and the zip is exactly what is on disk.
  Limit: several weeks of logs get heavy (about 100 MB for a week of 5 pings
  at 1/s); past that a period would have to be chosen before loading.
- **B. A plus a live feed from the running tools.** Incidents within a second,
  but every tool must be wired to the console and two sources merged without
  duplicates. Rejected: the need is after-the-fact analysis.
- **C. Local SQLite database.** Fast queries over months, but a heavy C
  dependency, every tool's writing changes, and the export becomes unreadable
  without RustyTools. Rejected: too much for the current log sizes.

## Design

### 1. Time zone in logs and station ID

- New log timestamp format, in the existing `timestamp` column and in the
  `[...]` prefix of text logs: `2026-12-06 15:30:04.123 +01:00` (local time
  plus offset, chrono `%Y-%m-%d %H:%M:%S%.3f %:z`). Each line stands alone.
  Excel will read it as text, accepted.
- Only what goes into log files changes. On-screen timestamps stay as they are.
- Station ID: a new setting, defaulting to the hostname, editable in Settings
  (for "Salon", or to tell apart two PCs with the same name). It is not written
  on every line; it goes in the zip manifest (below). Local logs in the console
  get the current station ID.
- Old logs (no offset) are read as the local time of their station, using the
  zone in the manifest (or this PC's zone for local logs), and flagged
  "approximate time" in the console.

### 2. DNS monitoring mode

- In the DNS tab, a monitoring option like Ping: repeat the same queries
  (each name × each server) every N seconds until stopped. Default interval:
  builder's call (5 s suggested).
- Writes a CSV in `logs/dns/`, with a new file prefix registered in
  `util::LOG_FILES`:
  `timestamp;server;type;query;status;rtt_ms;answer`, status `OK`, `TIMEOUT`,
  `ERROR: ...` (`NXDOMAIN` and similar answers count as errors, the message
  says which).
- The one-shot mode and its text log stay as they are.

### 3. Zip export (#26)

- Button "Export logs (zip)" in Settings next to Open and Delete, and the same
  in the Console. A save dialog (`rfd`) proposes
  `rustytools-logs-<station>-<YYYYMMDDTHHMMZ>.zip`.
- Contents: every file of every subfolder that `util::is_our_log` recognizes,
  at the same relative paths (`ping/ping_...csv`), plus `station.json`:
  station ID, hostname, OS, IANA time zone if known and current UTC offset,
  RustyTools version, export time in UTC.
- Library: the `zip` crate, minimal features (deflate). One code path for
  writing and reading on all three systems.

### 4. Console tab (#14)

**Loading**
- Sources: this PC's log folder, plus any zips imported with "Import zip".
  A zip is read in memory, never extracted to disk, and stays loaded until the
  app closes. A zip without `station.json` or with unreadable files is
  refused with a message; unknown files inside are ignored.
- Parsing runs in a background thread with progress shown; the UI stays
  usable. Reload re-reads local logs (imports stay).
- Events are stored compactly (station, tool and target names interned) and
  sorted by UTC.

**Station bar**: one checkbox per station (this PC first, then imports),
to include or hide it everywhere.

**Period selector**, filtering incidents, graphs and timeline at once:
- presets 15 min, 1 h, 6 h, 24 h, All, counted back from the last loaded
  event (not from now, so an imported zip from yesterday still shows its last
  hour);
- custom from/to, date and time to the second;
- "around" a time ± a margin (e.g. 18:31 ± 5 min);
- clicking an incident sets "around" on it.
- Times are shown in this PC's local time; hovering shows UTC and the origin
  station's local time.

**Incidents**
- Problem events: a lost ping (TIMEOUT or ERROR, not TOO_BIG), a latency spike,
  a failed DNS query (monitoring CSV).
- Latency spike: RTT above 3× the target's median over the previous minute and
  at least 50 ms above it. Both thresholds are settings.
- Problem events less than 2 s apart (setting) are grouped into one incident.
  This window absorbs clock skew between PCs.
- Classification by scope, most severe first:
  1. every target, on several stations
  2. every target, on one station
  3. the same target from several stations
  4. one target, on one station

  "Every target" means every target that station was monitoring at that time.
  Within a scope: loss before DNS failure before latency, then the longest
  first. Each incident shows start time, duration, what was hit and the
  likely source in plain words ("shared outage: box or provider",
  "problem on PC-BUREAU: Wi-Fi or cable", "path to or server 8.8.8.8",
  "DNS server 192.168.1.254 fails while pings pass", "isolated").
- DNS cases: DNS fails while pings pass, so the problem is DNS; both fail
  together, so it is the network; one server fails and the others answer, so
  it is that server.
- Traceroute (`mtr_*`): loss starting at a hop and carrying on to the
  destination names that hop as the source. Loss seen at one hop only is a
  router limiting its replies and is not an incident (same rule as
  `carried_loss` in the Traceroute tab).

**Graphs** (`egui_plot`): latency over time, one line per station × target;
losses as red marks. Same period as the selector.

**Raw timeline**: every line from every tool, text logs included, sorted by
time, columns time / station / tool / target / message. Filter by station,
tool, target, and "problems only".

## Calls made while writing this up (not discussed)

- A station "monitors" a target at time t when that target's ping (or
  traceroute destination) log has lines on both sides of t. Traceroute
  destinations count as targets.
- "Every target" needs at least two monitored targets; with only one, an
  incident is scope 3 or 4.
- Importing a zip whose station ID matches one already loaded (this PC or an
  earlier import) adds " (2)" to its name; the exact same zip twice is
  refused.
- Imported zips are untrusted: total uncompressed size is capped (2 GB) and
  files are read by name only, never written to disk.

## Left to the builder

- Internal module layout and data structures.
- Exact text of labels and incident explanations, within the meaning above.
- How the timeline renders many rows (virtual scrolling is expected).
- DNS monitoring default interval and file prefix.
- How traceroute hop incidents and ping incidents for the same target merge.
- Tests: at least parsing of each log format (old and new timestamps),
  time zone conversion, grouping across stations with skew, and each
  classification scope.
