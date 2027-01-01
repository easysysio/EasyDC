//! A user's wrong passwords and lockout, as each DC has them.
//!
//! DCs copy a lockout to each other, but not the count of wrong passwords or
//! the time of the last one: each DC keeps its own. So the Users page, which
//! reads one DC, can show no wrong password while another DC gets them. Asking
//! every DC shows where they arrive, which is where to look for what sends
//! them. A DC that does not answer is unknown, never taken to have none.

use std::collections::HashMap;
use std::time::Duration;

use ldap3::{Scope, SearchEntry};
use serde::Serialize;

use crate::{
    fsmo::Partitions,
    health::{self, DcInfo},
    ldap::{self, LdapResult, OP_TIMEOUT},
    models::Server,
    replication::{ago, url_for_host, utc},
};

/// How long a DC has to accept a connection.
const CONNECT: Duration = Duration::from_secs(5);
/// How long it has in all, so that one slow DC does not hold up the others'.
const WAIT: Duration = Duration::from_secs(10);

const LOCKED: i64 = 0x10;

/// The policy that applies to the user: when it locks the account.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Rules {
    /// Wrong passwords that lock the account; 0 never does.
    pub threshold: i64,
    /// Minutes after the last wrong password before the count starts again.
    pub window_minutes: i64,
    /// Minutes a lockout lasts; 0 is until an admin unlocks the account.
    pub lockout_minutes: i64,
}

/// What one DC holds for the user. Times are in Unix seconds, 0 for none.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
struct Held {
    count: i64,
    last_bad: i64,
    locked: bool,
    locked_at: i64,
}

#[derive(Debug, Serialize)]
pub struct OnDc {
    pub name: String,
    pub site: String,
    /// `locked`, `open` or `unknown`.
    pub state: &'static str,
    pub count: i64,
    /// The count is over: the next wrong password is counted as the first.
    pub over: bool,
    /// "2026-12-26 15:51 UTC (5 min ago)", or empty when there was none.
    pub last_bad: String,
    /// The newest wrong password of them all, when there are several DCs.
    pub newest: bool,
    pub locked_at: String,
    /// Why it is unknown.
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    /// None when the user's policy could not be read.
    pub rules: Option<Rules>,
    pub dcs: Vec<OnDc>,
}

fn when(unix: i64, now: i64) -> String {
    if unix <= 0 { String::new() } else { format!("{} ({})", utc(unix), ago((now - unix).max(0))) }
}

/// From the user's entry on a DC. The state the DC works out is on every
/// user, so without it the rest was not readable either.
fn held(e: &SearchEntry) -> Result<Held, String> {
    let num = |k: &str| health::attr_ci(e, k).parse::<i64>().unwrap_or(0);
    let time = |k: &str| match num(k) {
        t if t <= 0 => 0,
        t => health::filetime_to_unix(t),
    };
    let computed = health::attr_ci(e, "msDS-User-Account-Control-Computed");
    let computed: i64 = computed.parse().map_err(|_| "The account EasyDC signs in with may not read it.".to_string())?;
    let locked = computed & LOCKED != 0;
    // A DC has no count for a user until it gets a wrong password itself.
    Ok(Held { count: num("badPwdCount"), last_bad: time("badPasswordTime"), locked, locked_at: if locked { time("lockoutTime") } else { 0 } })
}

fn report(rules: Option<Rules>, read: Vec<(DcInfo, Result<Held, String>)>, now: i64) -> Report {
    let newest = read.iter().filter_map(|(_, h)| h.as_ref().ok()).map(|h| h.last_bad).max().unwrap_or(0);
    let several = read.len() > 1;
    let dcs = read
        .into_iter()
        .map(|(dc, h)| {
            let (h, note) = match h {
                Ok(h) => (Some(h), String::new()),
                Err(e) => (None, e),
            };
            let state = match h {
                None => "unknown",
                Some(h) if h.locked => "locked",
                Some(_) => "open",
            };
            let h = h.unwrap_or_default();
            let window = rules.map_or(0, |r| r.window_minutes * 60);
            OnDc {
                name: dc.name,
                site: dc.site,
                state,
                count: h.count,
                over: !h.locked && h.count > 0 && window > 0 && now - h.last_bad >= window,
                last_bad: when(h.last_bad, now),
                newest: several && h.last_bad > 0 && h.last_bad == newest,
                locked_at: when(h.locked_at, now),
                note,
            }
        })
        .collect();
    Report { rules, dcs }
}

/// The user, found by objectGUID: on another DC a new name or place may not
/// have arrived yet.
async fn read_on(conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> Result<Held, String> {
    let (found, _) = conn
        .with_timeout(OP_TIMEOUT)
        .search(
            base_dn,
            Scope::Subtree,
            &format!("(objectGUID={guid})"),
            vec!["badPwdCount", "badPasswordTime", "lockoutTime", "msDS-User-Account-Control-Computed"],
        )
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    match found.into_iter().next().map(SearchEntry::construct) {
        Some(e) => held(&e),
        None => Err("It does not have this user yet. Replication may be behind.".to_string()),
    }
}

async fn ask(server: &Server, dc: &DcInfo, base_dn: &str, guid: &str) -> Result<Held, String> {
    if dc.dns_host_name.is_empty() {
        return Err("It has no DNS name, so EasyDC cannot reach it.".to_string());
    }
    let url = url_for_host(&server.ldap_url, &dc.dns_host_name)
        .ok_or_else(|| format!("EasyDC cannot build an address for it from {}.", server.ldap_url))?;
    let asked = async {
        let mut conn = ldap::connect_url(server, &url, Some(CONNECT)).await?;
        let found = read_on(&mut conn, base_dn, guid).await;
        let _ = conn.unbind().await;
        found
    };
    match tokio::time::timeout(WAIT, asked).await {
        Ok(found) => found,
        Err(_) => Err(format!("It did not answer within {} seconds.", WAIT.as_secs())),
    }
}

/// When the user's policy locks the account; none when it cannot be read. A
/// PSO that cannot be read is never taken for the domain's policy.
async fn rules(conn: &mut ldap3::Ldap, base_dn: &str, pso: &str) -> Option<Rules> {
    let p = if pso.is_empty() {
        ldap::get_password_policy(conn, base_dn).await.ok()?
    } else {
        // Every PSO has a precedence of 1 or more: 0 means no right to read it.
        ldap::read_pso(conn, pso).await.ok()?.filter(|p| p.precedence > 0)?.policy
    };
    Some(Rules { threshold: p.lockout_threshold, window_minutes: p.observation_minutes, lockout_minutes: p.lockout_minutes })
}

/// Ask every DC, all at once, for what it holds about this user. `conn` is
/// used for the DC it is on; EasyDC signs in to the others with the same
/// account, whose password has just worked on that one.
pub async fn read(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> LdapResult<Report> {
    let filter = format!("(&(objectClass=user)(sAMAccountName={}))", ldap::ldap_escape(username));
    let (found, _) = conn
        .with_timeout(OP_TIMEOUT)
        .search(base_dn, Scope::Subtree, &filter, vec!["objectGUID", "msDS-ResultantPSO"])
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    let user = found.into_iter().next().map(SearchEntry::construct).ok_or_else(|| format!("User '{username}' not found"))?;
    let guid: String = user
        .bin_attrs
        .get("objectGUID")
        .and_then(|v| v.first())
        .map(|b| b.iter().map(|x| format!("\\{x:02x}")).collect())
        .ok_or("The DC gave no objectGUID for this user.")?;
    let rules = rules(conn, base_dn, &health::attr_ci(&user, "msDS-ResultantPSO")).await;

    let config_dn = Partitions::read(conn, base_dn).await.config;
    let dcs = health::load_dcs(conn, &config_dn).await?;
    let here = ldap::dc_hostname(conn).await.unwrap_or_default();

    let mut tasks = tokio::task::JoinSet::new();
    let mut read: HashMap<usize, Result<Held, String>> = HashMap::new();
    for (i, dc) in dcs.iter().enumerate() {
        if !here.is_empty() && dc.dns_host_name.eq_ignore_ascii_case(&here) {
            continue;
        }
        let (server, dc, base_dn, guid) = (server.clone(), dc.clone(), base_dn.to_string(), guid.clone());
        tasks.spawn(async move { (i, ask(&server, &dc, &base_dn, &guid).await) });
    }
    if let Some(i) = dcs.iter().position(|dc| !here.is_empty() && dc.dns_host_name.eq_ignore_ascii_case(&here)) {
        read.insert(i, read_on(conn, base_dn, &guid).await);
    }
    while let Some(done) = tasks.join_next().await {
        if let Ok((i, h)) = done {
            read.insert(i, h);
        }
    }
    let all = dcs
        .into_iter()
        .enumerate()
        .map(|(i, dc)| (dc, read.remove(&i).unwrap_or_else(|| Err("EasyDC could not ask it.".to_string()))))
        .collect();
    Ok(report(rules, all, health::now_unix()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_300_000;
    const RULES: Rules = Rules { threshold: 3, window_minutes: 30, lockout_minutes: 30 };

    fn dc(name: &str) -> DcInfo {
        DcInfo { name: name.into(), site: "Default-First-Site-Name".into(), dns_host_name: format!("{name}.lab.test"), guid: String::new() }
    }

    fn entry(attrs: &[(&str, &str)]) -> SearchEntry {
        SearchEntry {
            dn: "CN=ann,DC=lab,DC=test".into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect(),
            bin_attrs: HashMap::new(),
        }
    }

    #[test]
    fn a_dc_that_never_got_a_wrong_password_has_none() {
        let h = held(&entry(&[("msDS-User-Account-Control-Computed", "0")])).unwrap();
        assert_eq!(h, Held::default());
    }

    #[test]
    fn an_entry_without_the_computed_state_is_unknown_not_none() {
        assert!(held(&entry(&[("badPwdCount", "2")])).is_err());
    }

    #[test]
    fn a_lockout_that_ran_out_is_not_one() {
        let e = entry(&[("badPwdCount", "3"), ("lockoutTime", "134080000000000000"), ("msDS-User-Account-Control-Computed", "0")]);
        let h = held(&e).unwrap();
        assert!(!h.locked);
        assert_eq!((h.count, h.locked_at), (3, 0));
    }

    #[test]
    fn each_dc_keeps_its_own_count() {
        let r = report(
            Some(RULES),
            vec![
                (dc("DC1"), Ok(Held { count: 1, last_bad: NOW - 7_200, ..Held::default() })),
                (dc("DC2"), Ok(Held { count: 3, last_bad: NOW - 60, locked: true, locked_at: NOW - 60 })),
                (dc("DC3"), Err("no answer".into())),
            ],
            NOW,
        );
        let states: Vec<_> = r.dcs.iter().map(|d| (d.state, d.count, d.over, d.newest)).collect();
        assert_eq!(states, [("open", 1, true, false), ("locked", 3, false, true), ("unknown", 0, false, false)]);
        assert!(r.dcs[1].last_bad.ends_with(" ago)"), "{}", r.dcs[1].last_bad);
        assert!(!r.dcs[1].locked_at.is_empty());
        assert_eq!(r.dcs[2].note, "no answer");
    }

    #[test]
    fn nothing_is_newest_without_a_wrong_password_or_with_one_dc() {
        let none = report(Some(RULES), vec![(dc("DC1"), Ok(Held::default())), (dc("DC2"), Ok(Held::default()))], NOW);
        assert!(none.dcs.iter().all(|d| !d.newest && d.last_bad.is_empty() && !d.over));
        let one = report(Some(RULES), vec![(dc("DC1"), Ok(Held { count: 1, last_bad: NOW, ..Held::default() }))], NOW);
        assert!(!one.dcs[0].newest);
    }

    #[tokio::test]
    async fn a_dc_that_cannot_be_reached_is_an_error() {
        let server = Server {
            id: 0,
            name: "LAB".into(),
            ldap_url: "ldap://127.0.0.1:1".into(),
            bind_dn: String::new(),
            bind_password: String::new(),
            skip_tls: false,
        };
        let down = DcInfo { dns_host_name: "127.0.0.1".into(), ..dc("DC1") };
        assert!(ask(&server, &down, "DC=lab,DC=test", "\\00").await.unwrap_err().contains("turned the connection away"));
        let nameless = DcInfo { dns_host_name: String::new(), ..dc("DC2") };
        assert!(ask(&server, &nameless, "DC=lab,DC=test", "\\00").await.unwrap_err().contains("no DNS name"));
    }

    #[test]
    fn without_the_policy_a_count_is_never_called_over() {
        let r = report(None, vec![(dc("DC1"), Ok(Held { count: 2, last_bad: NOW - 90_000, ..Held::default() }))], NOW);
        assert!(!r.dcs[0].over);
    }
}
