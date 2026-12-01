//! Public IP page: the addresses the Internet sees (ipify), or any address
//! entered, with its reverse DNS, its operator (RIPEstat, from BGP) and its
//! registration (RDAP: network, country, abuse contact).

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::{ResolveError, ResolveErrorKind};
use hickory_resolver::Resolver;
use serde_json::Value;

use crate::util;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Cloudflare, then Google.
const PUBLIC_DNS: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
];

/// What the registry (RIR) holds for the block of the address.
pub struct Network {
    /// "FR-PROXAD (212.27.48.0/24)".
    pub name: String,
    /// Where the block is registered, not where the user is.
    pub country: Option<String>,
    pub abuse: Option<String>,
}

pub struct AddrInfo {
    pub ip: IpAddr,
    pub ptr: Result<String, String>,
    /// "AS12322 PROXAD Free SAS (212.27.32.0/19)".
    pub operator: Result<String, String>,
    pub network: Result<Network, String>,
    /// This connection's IPv4 only: no local interface holds the address.
    pub nat: Option<bool>,
}

pub struct Entry {
    pub title: &'static str,
    pub info: Result<AddrInfo, String>,
}

pub struct PublicIpReport {
    pub timestamp: String,
    pub entries: Vec<Entry>,
}

/// This connection's addresses, or `target`. Blocking: run it in a
/// background thread. Takes at most about 2 × TIMEOUT.
pub fn lookup(target: Option<IpAddr>) -> PublicIpReport {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .user_agent(concat!("RustyTools/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(3);
    opts.attempts = 1;
    // Public resolvers first: the router's DNS often answers the reverse of
    // our own IPv6 with this PC's local name. The system one is the fallback
    // for networks that block outside DNS.
    let public = NameServerConfigGroup::from_ips_clear(&PUBLIC_DNS, 53, true);
    let mut resolvers: Vec<Resolver> = Resolver::new(
        ResolverConfig::from_parts(None, vec![], public),
        opts.clone(),
    )
    .into_iter()
    .collect();
    resolvers.extend(crate::dns::system_resolver(&opts).map(|(r, _)| r));
    let ctx = (&agent, resolvers.as_slice());

    let entries = match target {
        Some(ip) => vec![Entry {
            title: "Address",
            info: details(ctx, ip, None),
        }],
        // Both families at once: without IPv6, its request only costs a timeout.
        None => std::thread::scope(|s| {
            let v6 = s.spawn(|| own(ctx, "https://api6.ipify.org"));
            let v4 = own(ctx, "https://api.ipify.org");
            let v6 = v6.join().unwrap_or_else(|_| Err("lookup crashed".into()));
            vec![
                Entry {
                    title: "IPv4",
                    info: v4.map_err(|e| format!("No IPv4 to the Internet: {e}")),
                },
                Entry {
                    title: "IPv6",
                    info: v6.map_err(|e| format!("No IPv6 to the Internet: {e}")),
                },
            ]
        }),
    };
    PublicIpReport {
        timestamp: util::now_str(),
        entries,
    }
}

type Ctx<'a> = (&'a ureq::Agent, &'a [Resolver]);

/// This connection's address as ipify (`url`) sees it, and its details.
fn own(ctx: Ctx, url: &str) -> Result<AddrInfo, String> {
    let text = get(ctx.0, url)?;
    let ip: IpAddr = text
        .trim()
        .parse()
        .map_err(|_| format!("unexpected answer from ipify: {text:?}"))?;
    let nat = ip.is_ipv4().then(|| {
        !netdev::get_interfaces()
            .iter()
            .any(|i| i.ipv4.iter().any(|n| IpAddr::V4(n.addr()) == ip))
    });
    details(ctx, ip, nat)
}

fn details((agent, resolvers): Ctx, ip: IpAddr, nat: Option<bool>) -> Result<AddrInfo, String> {
    if !is_public(ip) {
        return Err(format!(
            "{ip} is a private or reserved address: it is not on the Internet, \
             so no registry knows it"
        ));
    }
    let (ptr, operator, network) = std::thread::scope(|s| {
        let operator = s.spawn(|| operator(agent, ip));
        let network = s.spawn(|| network(agent, ip));
        let ptr = ptr(resolvers, ip);
        fn crashed<T>(_: Box<dyn std::any::Any + Send>) -> Result<T, String> {
            Err("lookup crashed".to_string())
        }
        (
            ptr,
            operator.join().unwrap_or_else(crashed),
            network.join().unwrap_or_else(crashed),
        )
    });
    Ok(AddrInfo {
        ip,
        ptr,
        operator,
        network,
        nat,
    })
}

/// Addresses that can be on the Internet (and so in BGP and the registries).
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b); // CGNAT, 100.64.0.0/10
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || shared
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.segments()[..2] == [0x2001, 0xdb8])
        }
    }
}

fn get(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    agent
        .get(url)
        .call()
        .and_then(|mut r| r.body_mut().read_to_string())
        .map_err(|e| match e {
            ureq::Error::StatusCode(429) => "too many requests, try again later".to_string(),
            e => e.to_string(),
        })
}

fn get_json(agent: &ureq::Agent, url: &str, service: &str) -> Result<Value, String> {
    serde_json::from_str(&get(agent, url)?).map_err(|_| format!("unexpected answer from {service}"))
}

fn ptr(resolvers: &[Resolver], ip: IpAddr) -> Result<String, String> {
    let mut error = "no DNS resolver".to_string();
    for r in resolvers {
        match r.reverse_lookup(ip) {
            Ok(names) => {
                let name = names.iter().next().ok_or("none")?.to_string();
                return Ok(name.trim_end_matches('.').to_string());
            }
            Err(e) if is_no_record(&e) => return Err("none".to_string()),
            // This resolver failed (blocked, timeout): try the next one.
            Err(e) => error = e.to_string(),
        }
    }
    Err(error)
}

fn is_no_record(e: &ResolveError) -> bool {
    matches!(e.kind(), ResolveErrorKind::NoRecordsFound { .. })
}

/// The AS that announces the address in BGP, from the RIPE NCC's RIPEstat
/// (worldwide routing data, not only Europe).
fn operator(agent: &ureq::Agent, ip: IpAddr) -> Result<String, String> {
    let url = format!(
        "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}&sourceapp=rustytools"
    );
    parse_operator(&get_json(agent, &url, "RIPEstat")?)
}

fn parse_operator(v: &Value) -> Result<String, String> {
    let data = &v["data"];
    if data["announced"] != true {
        return Err("not announced on the Internet (BGP)".to_string());
    }
    let asns: Vec<String> = data["asns"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| format!("AS{} {}", a["asn"], a["holder"].as_str().unwrap_or("")))
        .map(|s| s.trim().to_string())
        .collect();
    if asns.is_empty() {
        return Err("no origin AS".to_string());
    }
    let prefix = data["resource"].as_str().unwrap_or("?");
    Ok(format!("{} ({prefix})", asns.join(" / ")))
}

/// The registration of the address, over RDAP (the registries' successor to
/// whois); rdap.org redirects to the registry in charge (RIPE, ARIN…).
fn network(agent: &ureq::Agent, ip: IpAddr) -> Result<Network, String> {
    parse_rdap(&get_json(
        agent,
        &format!("https://rdap.org/ip/{ip}"),
        "RDAP",
    )?)
}

fn parse_rdap(v: &Value) -> Result<Network, String> {
    let name = v["name"].as_str().ok_or("unexpected answer from RDAP")?;
    let cidrs: Vec<String> = v["cidr0_cidrs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let prefix = c["v4prefix"].as_str().or(c["v6prefix"].as_str())?;
            Some(format!("{prefix}/{}", c["length"]))
        })
        .collect();
    let range = if cidrs.is_empty() {
        let bound = |k: &str| v[k].as_str().unwrap_or("?").to_string();
        format!("{} - {}", bound("startAddress"), bound("endAddress"))
    } else {
        cidrs.join(", ")
    };

    let mut entities = Vec::new();
    all_entities(&v["entities"], &mut entities);
    let with_role = |role: &'static str| {
        entities.iter().copied().filter(move |e| {
            e["roles"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))
        })
    };
    let abuse = with_role("abuse")
        .find_map(|e| vcard(e, "email")?[3].as_str())
        .map(String::from);
    // ARIN has no country on the network: the registrant's postal address
    // ends with it.
    let country = v["country"].as_str().map(String::from).or_else(|| {
        with_role("registrant").find_map(|e| {
            let label = vcard(e, "adr")?[1]["label"].as_str()?;
            label.lines().last().map(|l| l.trim().to_string())
        })
    });
    Ok(Network {
        name: format!("{name} ({range})"),
        country,
        abuse,
    })
}

fn all_entities<'a>(list: &'a Value, out: &mut Vec<&'a Value>) {
    for e in list.as_array().into_iter().flatten() {
        out.push(e);
        all_entities(&e["entities"], out);
    }
}

/// A property of an entity's vCard: ["email", {}, "text", "abuse@…"].
fn vcard<'a>(entity: &'a Value, property: &str) -> Option<&'a Value> {
    entity["vcardArray"][1]
        .as_array()?
        .iter()
        .find(|p| p[0].as_str() == Some(property))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_reserved_addresses_are_not_looked_up() {
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
            "::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["82.67.114.93", "8.8.8.8", "100.128.0.1", "2a01:e0a::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn ripestat_answers_are_parsed() {
        let v: Value = serde_json::from_str(
            r#"{"data":{"announced":true,"resource":"212.27.32.0/19",
                "asns":[{"asn":12322,"holder":"PROXAD Free SAS"}]}}"#,
        )
        .unwrap();
        assert_eq!(
            parse_operator(&v).unwrap(),
            "AS12322 PROXAD Free SAS (212.27.32.0/19)"
        );
        let v: Value = serde_json::from_str(r#"{"data":{"announced":false,"asns":[]}}"#).unwrap();
        assert!(parse_operator(&v).is_err());
    }

    #[test]
    fn rdap_answers_are_parsed_for_ripe_and_arin() {
        let ripe: Value = serde_json::from_str(
            r#"{"name":"FR-PROXAD","country":"FR","startAddress":"212.27.48.0",
                "endAddress":"212.27.48.255","cidr0_cidrs":[{"v4prefix":"212.27.48.0","length":24}],
                "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["version",{},"text","4.0"],
                ["email",{},"text","abuse@proxad.net"]]]}]}"#,
        )
        .unwrap();
        let n = parse_rdap(&ripe).unwrap();
        assert_eq!(n.name, "FR-PROXAD (212.27.48.0/24)");
        assert_eq!(n.country.as_deref(), Some("FR"));
        assert_eq!(n.abuse.as_deref(), Some("abuse@proxad.net"));

        // ARIN: no country nor cidr0, abuse nested under the registrant.
        let arin: Value = serde_json::from_str(
            r#"{"name":"GOGL","startAddress":"8.8.8.0","endAddress":"8.8.8.255",
                "entities":[{"roles":["registrant"],"vcardArray":["vcard",[
                ["adr",{"label":"1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"},"text",["","","","","","",""]]]],
                "entities":[{"roles":["abuse"],"vcardArray":["vcard",[
                ["email",{},"text","network-abuse@google.com"]]]}]}]}"#,
        )
        .unwrap();
        let n = parse_rdap(&arin).unwrap();
        assert_eq!(n.name, "GOGL (8.8.8.0 - 8.8.8.255)");
        assert_eq!(n.country.as_deref(), Some("United States"));
        assert_eq!(n.abuse.as_deref(), Some("network-abuse@google.com"));
        assert!(parse_rdap(&serde_json::json!({"errorCode": 404})).is_err());
    }

    /// `cargo test -- --ignored real_public_ip --nocapture`
    #[test]
    #[ignore = "needs Internet access"]
    fn real_public_ip() {
        let mut entries = lookup(None).entries;
        for ip in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "192.168.1.1"] {
            entries.extend(lookup(Some(ip.parse().unwrap())).entries);
        }
        for e in &entries {
            match &e.info {
                Ok(a) => {
                    let n = a.network.as_ref().map(|n| (&n.name, &n.country, &n.abuse));
                    eprintln!(
                        "{} {}: {:?} {:?} {n:?} nat={:?}",
                        e.title, a.ip, a.ptr, a.operator, a.nat
                    );
                }
                Err(err) => eprintln!("{}: {err}", e.title),
            }
        }
        assert!(entries[0].info.is_ok() || entries[1].info.is_ok());
        let google = entries[2].info.as_ref().unwrap();
        assert!(google.operator.as_ref().unwrap().starts_with("AS15169"));
        assert!(google.network.is_ok());
    }
}
