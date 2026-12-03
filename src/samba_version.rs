//! Which Samba each DC runs, as its rootDSE says.
//!
//! No version is free of problems, and distributions add fixes without
//! changing the version Samba reports: Ubuntu's 4.19.5 says `4.19.5-Ubuntu`
//! whatever its package revision. So EasyDC never recommends a version or
//! calls a package out of date by its number. It shows each DC's version,
//! and warns only when DCs run different release series (4.19 and 4.23),
//! which is normal while they are upgraded one at a time.

use std::time::Duration;

use serde::Serialize;

use crate::{health::DcInfo, models::Server};

/// How long a DC has to answer before its version is shown as unknown.
const WAIT: Duration = Duration::from_secs(4);

/// What to do about updates, the same for every version.
pub const ADVICE: &str = "Install your distribution's Samba updates as they come: distributions add fixes without \
    changing the version Samba reports, so the number alone does not show whether a DC is up to date. If you built \
    Samba yourself, run the latest release of a series Samba still supports. EasyDC does not go online to check.";

/// Samba's list of security releases.
pub const SECURITY_PAGE: &str = "https://www.samba.org/samba/history/security.html";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DcVersion {
    pub name: String,
    /// `vendorVersion` as the DC gives it, such as `4.19.5-Ubuntu`; empty when unknown.
    pub version: String,
    /// The release series, such as `4.19`; empty when unknown or not Samba.
    pub series: String,
    /// `vendorName` names Samba.
    pub samba: bool,
    /// What the page shows: the version, "not Samba (…)", or "unknown".
    pub label: String,
    /// Why the version is unknown.
    pub note: String,
}

impl DcVersion {
    /// From the DC's `vendorName` and `vendorVersion`. Windows gives neither.
    pub fn from_root(name: &str, vendor: &str, version: &str) -> DcVersion {
        let samba = vendor.to_lowercase().contains("samba");
        let version = version.trim().to_string();
        let series = if samba { series_of(&version).unwrap_or_default() } else { String::new() };
        let (label, note) = if samba && !version.is_empty() {
            (version.clone(), String::new())
        } else if samba {
            ("unknown".to_string(), "It says it is Samba, but gives no version.".to_string())
        } else if vendor.is_empty() && version.is_empty() {
            ("unknown".to_string(), "It gives no version. Windows DCs do not.".to_string())
        } else {
            (format!("not Samba ({})", [vendor, &version].join(" ").trim()), String::new())
        };
        DcVersion { name: name.to_string(), version, series, samba, label, note }
    }

    fn unknown(name: &str, why: String) -> DcVersion {
        DcVersion {
            name: name.to_string(),
            version: String::new(),
            series: String::new(),
            samba: false,
            label: "unknown".to_string(),
            note: why,
        }
    }
}

/// "4.19" from "4.19.5-Ubuntu" or "4.23.6-Ubuntu-4.23.6+dfsg-1ubuntu2.2".
pub fn series_of(version: &str) -> Option<String> {
    let number = version.split(['-', ' ', '+']).next()?;
    let mut parts = number.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(major) && digits(minor)).then(|| format!("{major}.{minor}"))
}

/// Ask every DC, all at once, without signing in.
pub async fn read(server: &Server, dcs: &[DcInfo]) -> Vec<DcVersion> {
    let mut tasks = tokio::task::JoinSet::new();
    for (i, dc) in dcs.iter().enumerate() {
        let server = server.clone();
        let dc = dc.clone();
        tasks.spawn(async move { (i, ask(&server, &dc).await) });
    }
    let mut out: Vec<(usize, DcVersion)> = Vec::new();
    while let Some(done) = tasks.join_next().await {
        if let Ok(v) = done {
            out.push(v);
        }
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, v)| v).collect()
}

async fn ask(server: &Server, dc: &DcInfo) -> DcVersion {
    if dc.dns_host_name.is_empty() {
        return DcVersion::unknown(&dc.name, "It has no DNS name, so EasyDC cannot reach it.".to_string());
    }
    let Some(url) = crate::replication::url_for_host(&server.ldap_url, &dc.dns_host_name) else {
        return DcVersion::unknown(&dc.name, format!("EasyDC cannot build an address for it from {}.", server.ldap_url));
    };
    match crate::ldap::read_root_at(server, &url, &["vendorName", "vendorVersion"], WAIT).await {
        Ok(e) => {
            let get = |n: &str| e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).and_then(|(_, v)| v.first().cloned());
            DcVersion::from_root(&dc.name, &get("vendorName").unwrap_or_default(), &get("vendorVersion").unwrap_or_default())
        }
        Err(e) => DcVersion::unknown(&dc.name, e),
    }
}

/// The Samba series the DCs run, in order, counting only DCs whose version
/// is known. An unknown DC is never taken to match the others.
pub fn series(versions: &[DcVersion]) -> Vec<String> {
    let mut s: Vec<String> = versions.iter().filter(|v| !v.series.is_empty()).map(|v| v.series.clone()).collect();
    s.sort_by_key(|x| x.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
    s.dedup();
    s
}

/// "4.19 on TESTDC and TESTDC2, 4.23 on TESTDC26", for a warning.
pub fn by_series(versions: &[DcVersion]) -> String {
    series(versions)
        .iter()
        .map(|s| {
            let names: Vec<&str> = versions.iter().filter(|v| &v.series == s).map(|v| v.name.as_str()).collect();
            format!("{s} on {}", join_and(&names))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn join_and(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_series_is_the_first_two_numbers() {
        assert_eq!(series_of("4.19.5-Ubuntu").as_deref(), Some("4.19"));
        assert_eq!(series_of("4.23.6-Ubuntu-4.23.6+dfsg-1ubuntu2.2").as_deref(), Some("4.23"));
        assert_eq!(series_of("4.22.11-Debian-4.22.11+dfsg-0+deb13u1").as_deref(), Some("4.22"));
        assert_eq!(series_of("4.21.0").as_deref(), Some("4.21"));
        assert_eq!(series_of("4.20.0rc1").as_deref(), Some("4.20"));
        assert_eq!(series_of(""), None);
        assert_eq!(series_of("Samba"), None);
    }

    #[test]
    fn what_each_dc_says() {
        let samba = DcVersion::from_root("DC1", "Samba Team (https://www.samba.org)", "4.19.5-Ubuntu");
        assert!(samba.samba);
        assert_eq!((samba.label.as_str(), samba.series.as_str()), ("4.19.5-Ubuntu", "4.19"));

        let windows = DcVersion::from_root("WIN1", "", "");
        assert!(!windows.samba);
        assert_eq!(windows.label, "unknown");
        assert!(windows.note.contains("Windows"));

        let other = DcVersion::from_root("X", "Someone Else", "1.2");
        assert_eq!(other.label, "not Samba (Someone Else 1.2)");
        assert_eq!(other.series, "", "only Samba's numbers are a Samba series");

        let silent = DcVersion::from_root("DC2", "Samba Team", "");
        assert_eq!(silent.label, "unknown");
    }

    #[test]
    fn unknown_dcs_are_not_a_match() {
        let v = [
            DcVersion::from_root("DC1", "Samba Team", "4.19.5-Ubuntu"),
            DcVersion::from_root("DC2", "Samba Team", "4.19.6"),
            DcVersion::unknown("DC3", "down".into()),
        ];
        assert_eq!(series(&v), ["4.19"], "two builds of one series are one series");
        let mixed = [
            DcVersion::from_root("DC10", "Samba Team", "4.23.6"),
            DcVersion::from_root("DC1", "Samba Team", "4.9.5"),
            DcVersion::from_root("DC2", "Samba Team", "4.19.5"),
        ];
        assert_eq!(series(&mixed), ["4.9", "4.19", "4.23"], "in number order, not text order");
        assert_eq!(by_series(&mixed), "4.9 on DC1, 4.19 on DC2, 4.23 on DC10");
    }

    #[test]
    fn names_are_joined_as_a_sentence() {
        assert_eq!(join_and(&["A"]), "A");
        assert_eq!(join_and(&["A", "B"]), "A and B");
        assert_eq!(join_and(&["A", "B", "C"]), "A, B and C");
    }
}
