# RustyTools — Network Diagnostics

Network diagnostics toolbox for administrators. Native desktop app (Rust,
egui) for **Windows, macOS and Linux**.

![Continuous ping with live statistics and latency graph](docs/screenshots/ping.png)

## Features

| Page | What it does |
|------|--------------|
| 🏠 **Home** | This computer at a glance: Internet access, name resolution, and the interface in use (IP, MAC, gateway, DNS servers, DHCP or static). |
| 📡 **Ping** | Several targets at once, live stats (loss, RTT, jitter) and latency graph. Packet size and Don't Fragment for MTU tests. |
| 🗺 **Traceroute** | MTR-style: every hop probed live (loss, latency, jitter), path re-checked every 60 s, ICMP rate-limiting flagged. |
| 📏 **MTU test** | Finds the path MTU and the TCP MSS to set on your router, and names the likely cause (PPPoE, VPN…). |
| 🚀 **Speedtest** | Download, upload and latency with iperf3: public French servers or your own. Latency under load (bufferbloat), UDP at a set rate (loss, jitter), both directions at once. Server mode tests between two PCs running RustyTools, nothing else to install. |
| 🌐 **DNS** | Compares the system resolver with custom servers. A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR. Monitoring mode repeats the queries and logs every answer. |
| 🌍 **Public IP** | The IPv4 and IPv6 the Internet sees (ipify), or any address: reverse DNS, operator and prefix (RIPEstat), network, registration country and abuse contact (RDAP), NAT or not. |
| 📨 **Packet sender** | UDP datagrams or TCP connections to any host and port. |
| 📋 **Console** | The logs of this PC and of other PCs (imported from their export zip) on one timeline: a row per station and target, losses in red, DNS failures in blue. Incidents are numbered bands, each with the likely source in a few words and a full explanation (several PCs at once, one PC, one target, past a given traceroute hop, DNS…). Drag across the timeline to zoom in. The **Raw logs** tab shows the lines of any period, or of the 30 s around an incident. |
| 📇 **ARP** | Neighbor table, subnet ICMP scan, MAC vendor lookup (offline database, or macvendors.com with the OUI prefix only). |
| 🖧 **Network config** | Interfaces, DNS, gateways and routing table, exportable as a report. |

Ping, Traceroute, DNS, MTU test and Packet sender can send from a chosen
interface or source IP (**Advanced** section).

<p>
  <img src="docs/screenshots/mtu.png" alt="MTU test result" width="49%">
  <img src="docs/screenshots/dns.png" alt="DNS comparison" width="49%">
</p>

### Console

Three PCs' logs in one place. Here two workstations lose every target at once while the server still reaches them, so the fault is on equipment the two share:

![Console timeline with an incident explained](docs/screenshots/console.png)

The raw lines around that incident, from every station:

![Console raw logs around an incident](docs/screenshots/console-logs.png)

These screenshots use the demo logs in [testdata/console](testdata/console), which you can import to try the Console.

## Download

Windows and macOS builds are on the
[releases page](https://github.com/SnoxV2/RustyTools/releases). Linux: build
from source.

The builds are not signed: on Windows, SmartScreen may ask for confirmation
(**More info**, then **Run anyway**); on macOS, right-click the file and
choose **Open** the first time.

## Build

Rust 1.88 or later (on Windows, also the Visual Studio Build Tools with
"Desktop development with C++"):

```bash
cargo build --release
```

Linux needs the GUI libraries (Debian/Ubuntu):

```bash
sudo apt install build-essential libgtk-3-dev libxcb-render0-dev \
  libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev
```

The CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo test` on all three systems.

## Good to know

- **No admin rights needed** on Windows and macOS. On Linux, ping uses
  unprivileged ICMP when `net.ipv4.ping_group_range` allows it (the default on
  recent distributions), otherwise root or `setcap cap_net_raw+ep`.
- **Windows firewall**: only the Speedtest server mode asks for access, since
  it listens for the other PC (port 5201 by default). Every other tool only
  sends and reads the replies.
- **Logs**: every tool writes timestamped files to `%LOCALAPPDATA%\RustyTools\logs`
  on Windows, `~/Library/Logs/RustyTools` on macOS and `~/.local/state/rustytools`
  on Linux (changeable in Settings, which also opens the folder). Each line
  carries its UTC offset, so logs from PCs in other time zones line up.
  **Export logs (zip)** in Settings or the Console packs them with the
  **Station ID** of the PC, to import in another PC's Console. Imported zips
  are kept in the `imports` subfolder and loaded again at every start, so
  PCs can be added over time (a zip dropped there by hand works too). Settings
  can also delete them, or remove every file RustyTools wrote and quit.
- **Speedtest** uses a lot of data (about 1.5 GB at 1 Gbit/s with the 10 s
  default). iperf3 Auto needs outbound TCP 5200–5240 and 9200–9240. Server
  mode listens on TCP 5201 (IPv4) and answers anyone who can reach it: stop
  it when you are done.
- **Updates**: Settings > **Check for updates** compares with the latest
  GitHub release. On Windows and macOS, **Install and restart** downloads it,
  checks it against the SHA-256 GitHub publishes, replaces the program and
  restarts it (the program's folder must be writable).
- **Privacy**: no telemetry, no automatic update check. At startup the Home
  page opens a TCP connection to 1.1.1.1 (8.8.8.8 if it fails) and resolves
  one.one.one.one; nothing else is sent unless you start a test. Public IP
  sends the address to ipify, 1.1.1.1/8.8.8.8, RIPEstat and RDAP (rdap.org
  and the registry in charge).

## License

[MIT](LICENSE). Bundled fonts under the SIL Open Font License 1.1:
[Inter](https://github.com/rsms/inter) (interface) and
[Zilla Slab](https://github.com/googlefonts/zilla-slab) (logo).
