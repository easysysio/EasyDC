//! Two things the DNS pages work out for themselves: where an address's PTR
//! record goes, and which records the DCs need.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::{health::DcInfo, ldap::DnsNode};

/// A name as DNS compares it: lowercase, without the final dot.
fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// The full name of `node` in `zone`: "@" is the zone itself.
pub fn fqdn(node: &str, zone: &str) -> String {
    let (node, zone) = (norm(node), norm(zone));
    if node == "@" || node.is_empty() { zone } else { format!("{node}.{zone}") }
}

// ── PTR records ───────────────────────────────────────────────────────────────

/// "10.7.168.192.in-addr.arpa", or the 32 nibbles of an IPv6 address under
/// ip6.arpa.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> =
                v6.octets().iter().rev().flat_map(|b| [format!("{:x}", b & 0xf), format!("{:x}", b >> 4)]).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

/// The most specific of `zones` that holds the address's PTR name, and the
/// name relative to it. Zones that are not reverse zones are passed over.
pub fn reverse_zone_for(ip: IpAddr, zones: &[String]) -> Option<(&str, String)> {
    let name = reverse_name(ip);
    zones
        .iter()
        .filter_map(|z| {
            let zn = norm(z);
            if !(zn.ends_with("in-addr.arpa") || zn.ends_with("ip6.arpa")) {
                return None;
            }
            if name == zn {
                Some((z.as_str(), "@".to_string(), zn.len()))
            } else {
                name.strip_suffix(&format!(".{zn}")).map(|node| (z.as_str(), node.to_string(), zn.len()))
            }
        })
        .max_by_key(|(_, _, len)| *len)
        .map(|(z, node, _)| (z, node))
}

// ── records the DCs need ──────────────────────────────────────────────────────

/// What the DCs are called, to recognise the records that point at them.
pub struct DcNames {
    hosts: HashSet<String>,
    guids: HashSet<String>,
}

impl DcNames {
    pub fn new(dcs: &[DcInfo]) -> DcNames {
        DcNames {
            hosts: dcs.iter().map(|d| norm(&d.dns_host_name)).filter(|h| !h.is_empty()).collect(),
            guids: dcs.iter().map(|d| d.guid.to_lowercase()).filter(|g| !g.is_empty()).collect(),
        }
    }

    fn is_dc(&self, host: &str) -> bool {
        self.hosts.contains(&norm(host))
    }
}

/// The addresses of the DCs' own host records in this zone.
pub fn dc_addresses(zone: &str, nodes: &[DnsNode], dcs: &DcNames) -> HashSet<String> {
    nodes
        .iter()
        .filter(|n| dcs.is_dc(&fqdn(&n.name, zone)))
        .flat_map(|n| n.records.iter())
        .filter(|r| r.record_type == "A" || r.record_type == "AAAA")
        .map(|r| r.value.trim().to_lowercase())
        .collect()
}

/// Why the DCs need this record, if they do. Only records that point at a DC
/// or that AD reserves count, so a DKIM, DMARC or ACME record under a name
/// starting with "_" is an ordinary record.
pub fn dc_need(zone: &str, node: &str, rtype: &str, value: &str, dcs: &DcNames, dc_ips: &HashSet<String>) -> Option<String> {
    let zone_n = norm(zone);
    let node_n = norm(node);
    let name = fqdn(node, zone);
    let address = rtype == "A" || rtype == "AAAA";
    let target = |v: &str| norm(v.split_whitespace().last().unwrap_or(""));
    match rtype {
        "NS" if node_n == "@" => Some("These are the zone's own name servers.".to_string()),
        "NS" if dcs.is_dc(&target(value)) => Some(format!("This hands {name} over to {}, a DC.", target(value))),
        _ if address && dcs.is_dc(&name) => Some(format!("This is the address of {name}, a DC. Clients and the other DCs reach it by this record.")),
        _ if address && node_n == "gc" && zone_n.starts_with("_msdcs.") => {
            Some("Clients find the global catalogs by this name.".to_string())
        }
        _ if address && (node_n == "domaindnszones" || node_n == "forestdnszones") => {
            Some("Clients and DCs find the DCs that hold this DNS partition by this name.".to_string())
        }
        _ if address && node_n == "@" && dc_ips.contains(&value.trim().to_lowercase()) => {
            Some("This is a DC's address under the domain's own name, which clients use to find the domain.".to_string())
        }
        "SRV" if dcs.is_dc(&target(value)) => {
            Some(format!("Clients find a service on {}, a DC, by this record.", target(value)))
        }
        "CNAME" if dcs.guids.contains(&node_n) && dcs.is_dc(&target(value)) => {
            Some(format!("The other DCs find {} by this record to replicate with it.", target(value)))
        }
        _ => None,
    }
}

/// How the page and the server name one record: two names can hold
/// byte-for-byte the same record, so its bytes alone are not enough.
pub fn record_key(node: &str, raw_hex: &str) -> String {
    format!("{node}|{raw_hex}")
}

/// What the page asks before such a record is changed or deleted.
pub fn dc_warning(need: &str) -> String {
    format!(
        "{need} Changing or deleting it can stop clients from finding the domain, or the DCs from replicating. \
         Samba adds a missing DC record back by itself, usually within 10 minutes, but it may not remove a wrong one."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::DnsRecord;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_most_specific_reverse_zone_holds_the_ptr() {
        let zones: Vec<String> =
            ["lab.test", "168.192.in-addr.arpa", "7.168.192.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa"].map(String::from).to_vec();
        assert_eq!(reverse_zone_for(ip("192.168.7.11"), &zones), Some(("7.168.192.in-addr.arpa", "11".to_string())));
        assert_eq!(reverse_zone_for(ip("192.168.9.5"), &zones), Some(("168.192.in-addr.arpa", "5.9".to_string())));
        assert_eq!(reverse_zone_for(ip("10.0.0.1"), &zones), None);
        let (zone, node) = reverse_zone_for(ip("2001:db8::1"), &zones).unwrap();
        assert_eq!(zone, "8.b.d.0.1.0.0.2.ip6.arpa");
        assert_eq!(node, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0");
        // A zone that only looks like a suffix is not one.
        let tricky: Vec<String> = ["68.192.in-addr.arpa".to_string()].to_vec();
        assert_eq!(reverse_zone_for(ip("192.168.7.11"), &tricky), None);
    }

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_name(ip("192.0.2.10")), "10.2.0.192.in-addr.arpa");
        assert!(reverse_name(ip("2001:db8::567:89ab")).starts_with("b.a.9.8.7.6.5.0.0.0.0.0"));
        assert!(reverse_name(ip("2001:db8::567:89ab")).ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
    }

    fn dcs() -> DcNames {
        DcNames::new(&[DcInfo {
            name: "TESTDC".into(),
            site: "Default-First-Site-Name".into(),
            dns_host_name: "testdc.lab.test".into(),
            guid: "6F1A9C3E-0000-4000-8000-00000000ABCD".into(),
        }])
    }

    fn node(name: &str, rtype: &str, value: &str) -> DnsNode {
        DnsNode {
            name: name.into(),
            records: vec![DnsRecord { node_name: name.into(), record_type: rtype.into(), value: value.into(), ttl: 900, raw_hex: String::new() }],
            tombstoned: false,
        }
    }

    #[test]
    fn the_records_the_dcs_need() {
        let d = dcs();
        let ips = dc_addresses("lab.test", &[node("testdc", "A", "192.168.7.11"), node("www", "A", "192.168.7.50")], &d);
        assert_eq!(ips, HashSet::from(["192.168.7.11".to_string()]));
        let need = |zone: &str, n: &str, t: &str, v: &str| dc_need(zone, n, t, v, &d, &ips);

        assert!(need("lab.test", "testdc", "A", "192.168.7.11").unwrap().contains("testdc.lab.test, a DC"));
        assert!(need("lab.test", "@", "A", "192.168.7.11").is_some(), "the domain's name with a DC's address");
        assert!(need("lab.test", "@", "NS", "testdc.lab.test").is_some());
        assert!(need("lab.test", "_ldap._tcp", "SRV", "0 100 389 testdc.lab.test.").is_some());
        assert!(need("lab.test", "_kerberos._udp.Default-First-Site-Name._sites", "SRV", "0 100 88 TESTDC.lab.test").is_some());
        assert!(need("_msdcs.lab.test", "6f1a9c3e-0000-4000-8000-00000000abcd", "CNAME", "testdc.lab.test").is_some());
        assert!(need("_msdcs.lab.test", "gc", "A", "192.168.7.11").is_some());
        assert!(need("lab.test", "DomainDnsZones", "A", "192.168.7.11").is_some());

        // Ordinary records, even under names starting with "_".
        assert_eq!(need("lab.test", "www", "A", "192.168.7.50"), None);
        assert_eq!(need("lab.test", "@", "A", "192.168.7.50"), None, "another address on the domain's name");
        assert_eq!(need("lab.test", "selector1._domainkey", "TXT", "v=DKIM1; p=abc"), None);
        assert_eq!(need("lab.test", "_dmarc", "TXT", "v=DMARC1; p=none"), None);
        assert_eq!(need("lab.test", "_acme-challenge", "TXT", "token"), None);
        assert_eq!(need("lab.test", "_sip._tcp", "SRV", "0 0 5060 pbx.lab.test"), None, "an SRV record for another server");
        assert_eq!(need("lab.test", "sub", "NS", "ns1.other.test"), None, "a delegation to another server");
        assert!(need("lab.test", "_msdcs", "NS", "testdc.lab.test").unwrap().contains("hands _msdcs.lab.test over to testdc.lab.test"));
        // Each reason fits its record: the domain's name is not a partition.
        assert!(need("lab.test", "@", "A", "192.168.7.11").unwrap().contains("domain's own name"));
        assert!(need("lab.test", "DomainDnsZones", "A", "192.168.7.11").unwrap().contains("partition"));
        assert_eq!(need("_msdcs.lab.test", "not-a-guid", "CNAME", "testdc.lab.test"), None);
    }
}
