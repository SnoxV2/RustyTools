//! Home page: a quick look at this computer's connection. Internet access,
//! name resolution, and the interface in use (addresses, MAC, DHCP).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(3);

/// Reached over TCP 443 to tell whether the Internet answers, in this order.
const INTERNET_PROBES: [(Ipv4Addr, &str); 2] = [
    (Ipv4Addr::new(1, 1, 1, 1), "Cloudflare"),
    (Ipv4Addr::new(8, 8, 8, 8), "Google"),
];

/// Resolved with the system's DNS servers.
pub const DNS_PROBE: &str = "one.one.one.one";

pub enum Addressing {
    /// With the DHCP server when the system tells it.
    Dhcp(Option<String>),
    Static,
    Unknown,
}

pub struct Iface {
    /// "Wi-Fi 2 (Wireless80211)".
    pub name: String,
    /// "192.168.1.20/24".
    pub ipv4: Vec<String>,
    /// Without the link-local fe80:: ones.
    pub ipv6: Vec<String>,
    pub mac: Option<String>,
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub addressing: Addressing,
}

pub struct HomeReport {
    pub hostname: String,
    /// The interface of the default route.
    pub iface: Result<Iface, String>,
    /// The probe that answered and how long its TCP handshake took.
    pub internet: Result<(&'static str, Duration), String>,
    /// The first address of DNS_PROBE and how long it took.
    pub dns: Result<(IpAddr, Duration), String>,
}

impl HomeReport {
    /// Every item reports what it found; nothing here fails the whole report.
    /// Blocking (a few seconds at worst): run it in a background thread.
    pub fn gather() -> HomeReport {
        std::thread::scope(|s| {
            let internet = s.spawn(internet);
            let dns = s.spawn(dns);
            let iface = netdev::get_default_interface()
                .map(iface)
                .map_err(|_| "no default route: this computer has no network access".to_string());
            HomeReport {
                hostname: gethostname::gethostname().to_string_lossy().into_owned(),
                iface,
                internet: internet.join().unwrap_or(Err("check crashed".into())),
                dns: dns.join().unwrap_or(Err("check crashed".into())),
            }
        })
    }
}

fn internet() -> Result<(&'static str, Duration), String> {
    let mut error = String::new();
    for (ip, name) in INTERNET_PROBES {
        let started = Instant::now();
        match TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), TIMEOUT) {
            Ok(_) => return Ok((name, started.elapsed())),
            Err(e) => error = e.to_string(),
        }
    }
    Err(error)
}

/// Asks the system's DNS servers directly: through the OS cache, a name
/// looked up minutes ago still resolves while the servers are down.
fn dns() -> Result<(IpAddr, Duration), String> {
    let mut opts = hickory_resolver::config::ResolverOpts::default();
    opts.timeout = TIMEOUT;
    opts.attempts = 1;
    let (resolver, _) = crate::dns::system_resolver(&opts)?;
    let started = Instant::now();
    let answer = resolver.lookup_ip(DNS_PROBE).map_err(|e| e.to_string())?;
    let ip = answer
        .iter()
        .find(IpAddr::is_ipv4)
        .or_else(|| answer.iter().next());
    Ok((ip.ok_or("no address in the answer")?, started.elapsed()))
}

fn iface(itf: netdev::Interface) -> Iface {
    let gateway = itf.gateway.as_ref().and_then(|gw| {
        let ips = gw.ipv4.iter().map(|ip| ip.to_string());
        let ips: Vec<String> = ips.chain(gw.ipv6.iter().map(|ip| ip.to_string())).collect();
        (!ips.is_empty()).then(|| ips.join(", "))
    });
    Iface {
        name: format!(
            "{} ({:?})",
            itf.friendly_name.as_deref().unwrap_or(&itf.name),
            itf.if_type
        ),
        ipv4: itf
            .ipv4
            .iter()
            .map(|n| format!("{}/{}", n.addr(), n.prefix_len()))
            .collect(),
        ipv6: itf
            .ipv6
            .iter()
            .filter(|n| !n.addr().is_unicast_link_local())
            .map(|n| format!("{}/{}", n.addr(), n.prefix_len()))
            .collect(),
        mac: itf.mac_addr.as_ref().map(|m| m.to_string()),
        gateway,
        dns_servers: itf
            .dns_servers
            .iter()
            .filter(|ip| crate::dns::is_real_dns_server(ip))
            .map(|ip| ip.to_string())
            .collect(),
        addressing: addressing(&itf.name),
    }
}

/// Standard output of a system tool, None when it cannot run.
fn stdout(prog: &str, args: &[&str]) -> Option<String> {
    let out = crate::util::os_command(prog).args(args).output().ok()?;
    Some(crate::util::decode_console(&out.stdout))
}

/// IPv4 addressing. Windows keeps it in the registry under the adapter
/// GUID, which is netdev's interface name; `reg` prints the values the same
/// way in every language.
#[cfg(windows)]
fn addressing(name: &str) -> Addressing {
    let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{name}");
    match stdout("reg", &["query", &key]) {
        Some(out) => parse_windows_registry(&out),
        None => Addressing::Unknown,
    }
}

/// `ip` marks the addresses a DHCP client set as "dynamic".
#[cfg(target_os = "linux")]
fn addressing(name: &str) -> Addressing {
    match stdout("ip", &["-4", "-o", "addr", "show", "dev", name]) {
        Some(out) if out.contains(" dynamic") => Addressing::Dhcp(None),
        Some(out) if out.contains(" inet ") => Addressing::Static,
        _ => Addressing::Unknown,
    }
}

/// `ipconfig getoption` only answers for an interface configured by DHCP.
#[cfg(target_os = "macos")]
fn addressing(name: &str) -> Addressing {
    match stdout("ipconfig", &["getoption", name, "server_identifier"]) {
        Some(out) if !out.trim().is_empty() => Addressing::Dhcp(Some(out.trim().to_string())),
        Some(_) => Addressing::Static,
        None => Addressing::Unknown,
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn addressing(_name: &str) -> Addressing {
    Addressing::Unknown
}

/// `reg query` output lines: "    EnableDHCP    REG_DWORD    0x1".
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_registry(out: &str) -> Addressing {
    let value = |name: &str| {
        out.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(name)).then(|| fields.nth(1).unwrap_or("").to_string())
        })
    };
    match value("EnableDHCP").as_deref() {
        // Without a lease yet, Windows writes 255.255.255.255 as the server.
        Some("0x1") => Addressing::Dhcp(
            value("DhcpServer").filter(|s| !s.is_empty() && s != "255.255.255.255"),
        ),
        Some("0x0") => Addressing::Static,
        _ => Addressing::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_registry_tells_dhcp_from_static() {
        let dhcp = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\...\\{943D}\r\n    EnableDHCP    REG_DWORD    0x1\r\n    DhcpServer    REG_SZ    192.168.1.254\r\n";
        assert!(matches!(
            parse_windows_registry(dhcp),
            Addressing::Dhcp(Some(s)) if s == "192.168.1.254"
        ));
        let fixed =
            "    EnableDHCP    REG_DWORD    0x0\r\n    IPAddress    REG_MULTI_SZ    10.0.0.5\r\n";
        assert!(matches!(parse_windows_registry(fixed), Addressing::Static));
        assert!(matches!(
            parse_windows_registry(
                "ERROR: The system was unable to find the specified registry key or value."
            ),
            Addressing::Unknown
        ));
    }

    /// `cargo test -- --ignored real_home --nocapture`
    #[test]
    #[ignore = "needs network access"]
    fn real_home() {
        let r = HomeReport::gather();
        let itf = r.iface.as_ref().expect("default interface");
        let addressing = match &itf.addressing {
            Addressing::Dhcp(server) => format!("DHCP {server:?}"),
            Addressing::Static => "static".to_string(),
            Addressing::Unknown => "unknown".to_string(),
        };
        eprintln!(
            "{} {:?} {:?} mac={:?} gw={:?} dns={:?} {addressing}",
            itf.name, itf.ipv4, itf.ipv6, itf.mac, itf.gateway, itf.dns_servers
        );
        eprintln!("internet={:?} dns={:?}", r.internet, r.dns);
        assert!(r.internet.is_ok() && r.dns.is_ok());
        assert!(!matches!(itf.addressing, Addressing::Unknown));
    }
}
