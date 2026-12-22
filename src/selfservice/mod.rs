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
/// for none. It must not be EasyDC's own.
pub fn port(env: Option<&str>, easydc_port: u16) -> Result<Option<u16>, String> {
    let name = "EASYDC_SELF_SERVICE_PORT";
    let port = match env.map(str::trim) {
        None | Some("") => 4000,
        Some(v) if v.eq_ignore_ascii_case("off") => return Ok(None),
        Some(v) => crate::parse_port_value(v, name)?,
    };
    if port == easydc_port {
        return Err(format!("{name}: {port} is EasyDC's own port. Self-service needs a port of its own, or off."));
    }
    Ok(Some(port))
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
        assert_eq!(super::port(None, 3000), Ok(Some(4000)));
        assert_eq!(super::port(Some(" "), 3000), Ok(Some(4000)));
        assert_eq!(super::port(Some("4443"), 3000), Ok(Some(4443)));
        assert_eq!(super::port(Some("OFF"), 3000), Ok(None));
        assert!(super::port(Some("3000"), 3000).is_err(), "not EasyDC's own");
        assert!(super::port(Some("4000"), 4000).is_err());
        assert!(super::port(Some("nope"), 3000).is_err());
    }
}
