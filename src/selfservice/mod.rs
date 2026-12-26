//! Self-service for domain users: a site of its own, on its own port, where
//! people change their own password, phone numbers, office and SSH keys.
//!
//! It is part of EasyDC's program but shares nothing with EasyDC's pages:
//! not the port, the sign-in, the cookie or the sessions. It reaches the
//! domain with a limited account of its own, never with EasyDC's bind
//! account, so a mistake here cannot do what EasyDC's account can.

pub mod directory;
pub mod guard;
pub mod pages;
pub mod session;
pub mod settings;

static LISTENING: std::sync::OnceLock<Option<u16>> = std::sync::OnceLock::new();

/// The port self-service is listening on, if it is.
pub fn listening() -> Option<u16> {
    LISTENING.get().copied().flatten()
}

/// Set once, at start-up.
pub fn set_listening(port: Option<u16>) {
    let _ = LISTENING.set(port);
}

/// The address people open, from the address EasyDC was reached at:
/// `https://dc.example.com:4000/`.
pub fn site_address(easydc_host: &str, port: u16) -> String {
    let host = match easydc_host.rsplit_once(':') {
        // An IPv6 address keeps its brackets; only a port after them goes.
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.is_empty() && (!h.contains(':') || h.ends_with(']')) => h,
        _ => easydc_host,
    };
    format!("https://{host}:{port}/")
}

/// Self-service's port: EASYDC_SELF_SERVICE_PORT, 4000 by default, or `off`
/// for none. When it is EasyDC's own port, self-service is off and the
/// second value says why: EasyDC itself still starts.
pub fn port(env: Option<&str>, easydc_port: u16) -> Result<(Option<u16>, Option<String>), String> {
    let name = "EASYDC_SELF_SERVICE_PORT";
    let port = match env.map(str::trim) {
        None | Some("") => 4000,
        Some(v) if v.eq_ignore_ascii_case("off") => return Ok((None, None)),
        Some(v) => crate::parse_port_value(v, name)?,
    };
    if port == easydc_port {
        return Ok((None, Some(format!(
            "self-service is off: port {port} is EasyDC's own. Set {name} to another port to use it, or to off."
        ))));
    }
    Ok((Some(port), None))
}

// ── who is asking ────────────────────────────────────────────────────────────

use std::net::{IpAddr, SocketAddr};

/// A network: an address and how many of its leading bits count.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

impl Net {
    fn parse(text: &str) -> Option<Net> {
        let (addr, bits) = match text.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (text, None),
        };
        let addr = addr.trim().parse::<IpAddr>().ok()?.to_canonical();
        let most = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => most,
            Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= most)?,
        };
        Some(Net { addr, bits })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.bits)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// EASYDC_TRUSTED_PROXIES: the reverse proxies, by address or network
/// (`10.0.0.5, 172.16.0.0/12`), whose X-Forwarded-For is believed. A proxy
/// on this machine always is.
pub fn trusted_proxies(env: Option<&str>) -> Result<Vec<Net>, String> {
    env.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| Net::parse(t).ok_or_else(|| format!("EASYDC_TRUSTED_PROXIES: {t} is not an address or a network such as 10.0.0.0/8.")))
        .collect()
}

static PROXIES: std::sync::OnceLock<Vec<Net>> = std::sync::OnceLock::new();

/// Set once, at start-up.
pub fn set_trusted_proxies(nets: Vec<Net>) {
    let _ = PROXIES.set(nets);
}

/// One address in X-Forwarded-For, as proxies write it: alone, or with the
/// port, `198.51.100.1:51234` or `[2001:db8::1]:51234`.
fn hop(text: &str) -> Option<IpAddr> {
    let t = text.trim();
    let bracketed = || t.strip_prefix('[')?.strip_suffix(']')?.parse().ok();
    t.parse().ok().or_else(|| t.parse::<SocketAddr>().ok().map(|a| a.ip())).or_else(bracketed)
}

/// The address a request came from: the connection's, or behind a trusted
/// proxy the last one before it in X-Forwarded-For. What is left of an entry
/// that cannot be read is not believed: the visitor may have sent it.
/// An IPv6 address stands
/// for its whole /64, which one machine can have all of.
pub fn client(peer: IpAddr, headers: &axum::http::HeaderMap, proxies: &[Net]) -> String {
    let trusted = |ip: IpAddr| ip.is_loopback() || proxies.iter().any(|n| n.contains(ip));
    let mut client = peer.to_canonical();
    if trusted(client) {
        let lines: Vec<_> = headers.get_all("x-forwarded-for").iter().map(|v| String::from_utf8_lossy(v.as_bytes())).collect();
        for entry in lines.iter().rev().flat_map(|l| l.rsplit(',')) {
            let Some(ip) = hop(entry) else { break };
            client = ip.to_canonical();
            if !trusted(client) {
                break;
            }
        }
    }
    match client {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        v4 => v4.to_string(),
    }
}

/// [`client`], with the proxies set at start-up.
pub fn client_address(peer: IpAddr, headers: &axum::http::HeaderMap) -> String {
    client(peer, headers, PROXIES.get().map_or(&[], Vec::as_slice))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_address_is_easydcs_host_on_the_self_service_port() {
        assert_eq!(super::site_address("dc.lab.test:3000", 4000), "https://dc.lab.test:4000/");
        assert_eq!(super::site_address("dc.lab.test", 4000), "https://dc.lab.test:4000/");
        assert_eq!(super::site_address("[fd00::5]:3000", 4000), "https://[fd00::5]:4000/");
        assert_eq!(super::site_address("[fd00::5]", 4000), "https://[fd00::5]:4000/");
    }

    #[test]
    fn the_port_is_4000_unless_set() {
        assert_eq!(super::port(None, 3000), Ok((Some(4000), None)));
        assert_eq!(super::port(Some(" "), 3000), Ok((Some(4000), None)));
        assert_eq!(super::port(Some("4443"), 3000), Ok((Some(4443), None)));
        assert_eq!(super::port(Some("OFF"), 3000), Ok((None, None)));
        assert!(super::port(Some("nope"), 3000).is_err());
        // EasyDC's own port: EasyDC still starts, without self-service.
        for (env, easydc) in [(None, 4000), (Some("4000"), 4000), (Some("3000"), 3000)] {
            let (port, why) = super::port(env, easydc).unwrap();
            assert_eq!(port, None);
            assert!(why.unwrap().contains("is EasyDC's own"));
        }
    }

    #[test]
    fn the_address_is_the_proxys_client_only_behind_a_trusted_proxy() {
        use axum::http::HeaderMap;
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let proxies = super::trusted_proxies(Some("172.16.0.0/12, 10.0.0.5")).unwrap();
        let xff = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", v.parse().unwrap());
            h
        };
        let client = |peer: &str, h: &HeaderMap| super::client(ip(peer), h, &proxies);
        assert_eq!(client("192.0.2.9", &xff("198.51.100.1")), "192.0.2.9", "a client cannot say who it is");
        assert_eq!(client("172.18.0.2", &xff("198.51.100.1")), "198.51.100.1");
        assert_eq!(client("10.0.0.5", &xff("6.6.6.6, 198.51.100.1")), "198.51.100.1", "only the hop the proxy saw");
        assert_eq!(client("127.0.0.1", &xff("198.51.100.2")), "198.51.100.2", "a proxy on this machine");
        assert_eq!(client("172.18.0.2", &HeaderMap::new()), "172.18.0.2");
        // A proxy that writes the port: its entry counts, not the visitor's before it.
        assert_eq!(client("10.0.0.5", &xff("10.1.1.1, 198.51.100.1:51234")), "198.51.100.1");
        assert_eq!(client("10.0.0.5", &xff("6.6.6.6, [2001:db8:1:2::9]:443")), "2001:db8:1:2::/64");
        assert_eq!(client("10.0.0.5", &xff("6.6.6.6, [2001:db8:1:2::9]")), "2001:db8:1:2::/64");
        assert_eq!(client("10.0.0.5", &xff("6.6.6.6, unknown")), "10.0.0.5", "nothing before an entry that cannot be read");
        assert_eq!(client("10.0.0.5", &xff("6.6.6.6, 172.16.0.9:80")), "6.6.6.6", "through two trusted proxies");
        let mut two = xff("6.6.6.6");
        two.append("x-forwarded-for", "198.51.100.1:5".parse().unwrap());
        assert_eq!(client("10.0.0.5", &two), "198.51.100.1", "the last header line is the proxy's");
        let mut odd = HeaderMap::new();
        odd.insert("x-forwarded-for", axum::http::HeaderValue::from_bytes(b"\xff, 198.51.100.1").unwrap());
        assert_eq!(client("10.0.0.5", &odd), "198.51.100.1");
        assert_eq!(client("2001:db8:1:2:aaaa::1", &HeaderMap::new()), "2001:db8:1:2::/64");
        assert_eq!(client("::ffff:192.0.2.9", &HeaderMap::new()), "192.0.2.9");
        assert!(super::trusted_proxies(Some("10.0.0.0/33")).is_err());
        assert!(super::trusted_proxies(Some("proxy.lab")).is_err());
        assert_eq!(super::trusted_proxies(None).unwrap(), vec![]);
        assert!(super::trusted_proxies(Some("::/0")).unwrap()[0].contains(ip("2001:db8::1")));
    }
}
