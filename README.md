# RustyTools — Network Diagnostics

Diagnostic tool for network, system and security administrators. Native GUI
application (egui), cross-platform: **Windows, macOS, Linux**.

## Look & feel

- Single warm dark theme with Claude-orange (`#D97757`) accents, applied
  globally.
- Visual identity: the "R" signal-tile logo (Zilla Slab on an orange tile with
  engraved signal rings) is drawn as a vector at runtime and reused as the
  window/dock icon.
- Fixed left navigation menu with one entry (icon + label) per page. Layouts
  and side panels are resizable/responsive.
- Each page has buttons to open or clear its log subfolder; Settings has direct
  shortcuts to every subfolder.

## Features

### 📡 Continuous ping
- Ping multiple targets simultaneously (IP or FQDN, one per line)
- Configurable interval and timeout (typed fields, persisted)
- **Packet size** and **Don't Fragment** flag to test the path MTU: a packet
  larger than the path MTU is reported as `TOO_BIG` instead of being
  fragmented (payload + 28 = IPv4 packet size, so 1472 fits a 1500 MTU)
- **PingPlotter-style latency graph** as the main view, with one colored line
  per target and red markers on packet loss
- Live statistics: sent, received, loss (%), last/min/avg/max RTT, jitter
- One timestamped CSV log file per target:
  `logs/ping/ping_<date>_<target>.csv` with
  `timestamp;target;ip;seq;status;rtt_ms;jitter_ms`
  (status: `OK`, `TIMEOUT` on packet loss, `TOO_BIG` when Don't Fragment
  is set and the packet exceeds the path MTU, or `ERROR: …`)

Jitter is the variation between two consecutive RTTs; the table shows the
session average. `TOO_BIG` replies are answers about the path, not packet
loss: they get their own **Too big** column and amber markers on the graph,
and the loss % does not count them.

### 🛣 Traceroute (MTR-style)
- **WinMTR / PingPlotter-style live view**: the path is discovered with the
  system traceroute and every responding hop is probed continuously — each
  hop row shows loss %, sent, last/avg/best/worst latency and jitter
- Probing starts right away: the destination from the first second, each
  hop as soon as discovery reports it (no waiting for a slow discovery)
- The path is **re-checked every 60 s**: after a route change the table
  shows the new hops and probes them; statistics are kept per address
- Configurable hop limit (max hops), probe interval and probe timeout
- Optional reverse DNS on hops (resolved in the background, without
  delaying the probes)
- **ICMP rate limiting detection**: many routers limit the ICMP replies they
  send, which shows as loss on that hop only. Loss that does not carry on to
  the following hops is greyed out and marked "rate-limited?"; real loss shows
  on every hop up to the destination
- Multiple targets in parallel
- Logs per target: `logs/traceroute/discovery_<date>_<target>.log` (raw path
  discovery) and `logs/traceroute/mtr_<date>_<target>.csv` (every probe)
- Path discovery uses the system tool: `tracert` (Windows), `traceroute`
  (macOS/Linux), with a `tracepath` fallback on Linux

### 📏 MTU test
- Finds the **path MTU** toward a target beyond the internet exit (1.1.1.1
  by default) and the **TCP MSS** that follows (MTU − 40 for IPv4, MTU − 60
  for IPv6), e.g. to set a router's WAN MTU and MSS clamping
- Pings with the Don't Fragment flag and a **binary search** on the size
  (about 12 probes for a 1500-byte maximum); one byte above a passing
  maximum tells "exactly 1500" from "at least" (jumbo frames, up to 9000)
- A size is too big when it is refused (local interface, or a router's
  "fragmentation needed") or when **every attempt** goes unanswered (a path
  that silently drops big packets); several attempts per size keep an
  ordinary loss from being taken for "too big"
- Names the usual cause of the result (PPPoE 1492, GRE 1476, IP-in-IP 1480,
  WireGuard 1420, VPN/IPsec overhead…) and gives the system `ping` command
  to check it by hand
- IPv4 targets (Don't Fragment is an IPv4 flag); source interface/IP
  selectable in **Advanced**
- Every probe logged to `logs/mtu/mtu_<date>_<target>.csv`
  (`timestamp;target;ip;payload;packet_size;attempt;result;rtt_ms`, plus a
  `# result:` summary line)

### Advanced source selection (Ping, Traceroute, DNS, MTU test)
Each of these tabs has an **Advanced** section to pick the probe source —
default behavior (system routing) is unchanged unless you opt in:
- **Source interface**: choose among the detected interfaces (refreshable
  list); probes are bound to that interface's address (plus
  `SO_BINDTODEVICE` on Linux / `IP_BOUND_IF` on macOS)
- **Custom source IP**: bind probes to a specific local address
- Traceroute passes `-s`/`-i` to the system tool on macOS/Linux; Windows
  `tracert` has no source option so only the per-hop probing honors it
- For DNS the source applies to the custom servers (not the system resolver)

### 🌐 DNS lookup
- Resolve names with the **system DNS** and/or a list of **custom DNS
  servers** (8.8.8.8, 1.1.1.1, a local AD controller, …) and compare the
  answers side by side
- Record types: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR — entering an IP
  automatically performs a reverse (PTR) lookup
- Per-query timing, one timestamped log file per run in `logs/dns/`

### 📇 ARP
- Lists the devices in the host ARP/neighbor table (`arp`/`ip neigh`):
  IP, MAC, interface, state
- **Subnet ICMP scan** — pick one of the detected local subnets and sweep it
  (one probe per host, 1 s timeout, run concurrently) to reveal hosts not yet
  in the ARP table; responding hosts populate the cache and the table is
  refreshed automatically
- **Search** by IP or MAC to find a machine; **resolve a single row's vendor**
  on demand
- **Vendor identification on demand**, with two selectable sources:
  - **Local OUI database** — embedded IEEE OUI database (offline, instant)
  - **Online (macvendors.com)** — queries the macvendors.com API via the
    system `curl`; only the OUI prefix (zero-padded) is sent, never the full
    device MAC, and unique OUIs are throttled to ~1 request/second
- Optional **auto-refresh** every 3 s (checkbox)
- Table export (with vendors) to `logs/arp/`

### 📨 Packet sender
- Send **UDP** datagrams or open **TCP** connections to a destination and
  port, with an optional text payload, a packet count and an interval
- **Source selection**: pick the source interface or a custom source IP; the
  log shows the local address and port really used
- Each line reports the outcome: reply size and preview, no reply, TCP
  connect time, connection refused / timed out
- One timestamped log file per run in `logs/packet/`

### 🖧 Network configuration
- Hostname, DNS domain, DNS servers
- Interfaces: state (UP/DOWN), type, MAC, IPv4 + mask, IPv6, gateway, DNS,
  default interface
- Full routing table
- Raw output of the system tools (`ipconfig /all`, `ifconfig`, `ip addr`, …)
- Full report export to a text file in `logs/netconfig/`

### ⚙ Settings
- Log folder, selected with the native folder picker
- Settings (log folder, intervals, timeouts, hop limit, …) are saved
  automatically in the platform config directory and persist across restarts
- The `ping/`, `traceroute/`, `mtu/`, `dns/`, `arp/`, `packet/` and `netconfig/`
  subfolders are created automatically inside the log folder
- Every feature page has a **Delete log files** button (with confirmation)
  that empties its own log subfolder, plus a **Clear results** button for
  the current view
- **Remove all traces and quit** (with confirmation): deletes the log files
  written by RustyTools and its settings file, then closes the application.
  Only files matching its own names are deleted and folders are removed only
  when empty, so nothing else is ever touched

## Download

Windows and macOS binaries are attached to each
[release](https://github.com/SnoxV2/RustyTools/releases). Linux: build from
source (below).

[Code signing policy](CODE_SIGNING_POLICY.md): the Windows executable is
being set up for signing — free code signing provided by
[SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org). The macOS binary is not signed:
Gatekeeper blocks its first launch (right-click it and choose Open).

## Building

Requires [Rust](https://rustup.rs) 1.88 or later. On Windows, the MSVC
toolchain also needs the Visual Studio Build Tools ("Desktop development
with C++").

Checks run by the CI: `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings` and `cargo test`. A live traceroute test needs network access and
is skipped by default: `cargo test -- --ignored --nocapture live_trace`.

```bash
cargo build --release
```

The binary is `target/release/rustytools` (`rustytools.exe` on Windows).
Build on (or for) each target OS to get the three executables.

System dependencies on Linux (Debian/Ubuntu example) for the GUI and dialogs:

```bash
sudo apt install build-essential libgtk-3-dev libxcb-render0-dev \
  libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev
```

## ICMP privileges

| OS | Behaviour |
|----|-----------|
| Windows | No privileges required (`IcmpSendEcho` API) |
| macOS | No privileges required (ICMP datagram socket) |
| Linux | Unprivileged socket when `net.ipv4.ping_group_range` allows it (the default on recent distributions); otherwise automatic fallback to a raw socket, which requires root or `setcap cap_net_raw+ep` |

If neither mode is available, the error is shown in the UI with the fix.

## Logs

All files are written under the log folder configured in Settings
(`Documents/RustyTools/logs` by default), in the `ping/`, `traceroute/`, `mtu/`,
`dns/`, `arp/`, `packet/` and `netconfig/` subfolders. Every line is timestamped with
millisecond precision.

## License

RustyTools is released under the [MIT License](LICENSE).

## Credits

Bundled fonts (`assets/fonts/`), both licensed under the SIL Open Font
License 1.1:
- [Inter](https://github.com/rsms/inter) by The Inter Project Authors, for
  the interface (Latin subset, `Inter-LICENSE.txt`)
- [Zilla Slab](https://github.com/googlefonts/zilla-slab) by Typotheque / The
  Mozilla Foundation, for the logo and wordmark
