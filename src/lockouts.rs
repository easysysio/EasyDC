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

/// The user's DN on this DC and what it holds; none when it does not have the
/// user yet. Found by objectGUID: a new name or place may not have arrived.
async fn read_on(conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> Result<Option<(String, Held)>, String> {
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
    found.into_iter().next().map(SearchEntry::construct).map(|e| held(&e).map(|h| (e.dn, h))).transpose()
}

/// What to do on a DC.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Task {
    Read,
    /// Read, then clear a lockout or a count of wrong passwords, if there is one.
    Unlock,
    /// Read, then clear a count of wrong passwords, but leave a lockout.
    StartAgain,
}

impl Task {
    fn clears(self, h: &Held) -> bool {
        match self {
            Task::Read => false,
            Task::Unlock => h.locked || h.count > 0,
            Task::StartAgain => !h.locked && h.count > 0,
        }
    }
}

async fn ask(server: &Server, dc: &DcInfo, base_dn: &str, guid: &str, task: Task) -> Result<Option<Held>, String> {
    if dc.dns_host_name.is_empty() {
        return Err("It has no DNS name, so EasyDC cannot reach it.".to_string());
    }
    let url = url_for_host(&server.ldap_url, &dc.dns_host_name)
        .ok_or_else(|| format!("EasyDC cannot build an address for it from {}.", server.ldap_url))?;
    let asked = async {
        let mut conn = ldap::connect_url(server, &url, Some(CONNECT)).await?;
        let mut found = read_on(&mut conn, base_dn, guid).await;
        if let Ok(Some((dn, h))) = &found
            && task.clears(h)
            && let Err(e) = ldap::clear_lockout(&mut conn, dn).await
        {
            found = Err(e);
        }
        let _ = conn.unbind().await;
        found.map(|f| f.map(|(_, h)| h))
    };
    match tokio::time::timeout(WAIT, asked).await {
        Ok(found) => found,
        Err(_) => Err(format!("It did not answer within {} seconds.", WAIT.as_secs())),
    }
}

/// The domain's DCs, and which of them `conn` is on.
async fn all_dcs(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<(Vec<DcInfo>, Option<usize>)> {
    let config_dn = Partitions::read(conn, base_dn).await.config;
    let dcs = health::load_dcs(conn, &config_dn).await?;
    let name = ldap::dc_hostname(conn).await.unwrap_or_default();
    let here = dcs.iter().position(|dc| !name.is_empty() && dc.dns_host_name.eq_ignore_ascii_case(&name));
    Ok((dcs, here))
}

type Answers = HashMap<usize, Result<Option<Held>, String>>;

/// Ask every DC but `here`, all at once. EasyDC signs in to them with the
/// account whose password has just worked on that one.
async fn ask_others(server: &Server, dcs: &[DcInfo], here: Option<usize>, base_dn: &str, guid: &str, task: Task) -> Answers {
    let mut tasks = tokio::task::JoinSet::new();
    for (i, dc) in dcs.iter().enumerate().filter(|(i, _)| Some(*i) != here) {
        let (server, dc, base_dn, guid) = (server.clone(), dc.clone(), base_dn.to_string(), guid.to_string());
        tasks.spawn(async move { (i, ask(&server, &dc, &base_dn, &guid, task).await) });
    }
    let mut answers = Answers::new();
    while let Some(done) = tasks.join_next().await {
        if let Ok((i, a)) = done {
            answers.insert(i, a);
        }
    }
    answers
}

fn answer(answers: &mut Answers, i: usize) -> Result<Option<Held>, String> {
    answers.remove(&i).unwrap_or_else(|| Err("EasyDC could not ask it.".to_string()))
}

/// The user's objectGUID, escaped for a filter, and the PSO that applies.
async fn find(conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> LdapResult<(String, String)> {
    let filter = format!("(&(objectClass=user)(sAMAccountName={}))", ldap::ldap_escape(username));
    let (found, _) = conn
        .with_timeout(OP_TIMEOUT)
        .search(base_dn, Scope::Subtree, &filter, vec!["objectGUID", "msDS-ResultantPSO"])
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    let user = found.into_iter().next().map(SearchEntry::construct).ok_or_else(|| format!("User '{username}' not found"))?;
    let guid = user
        .bin_attrs
        .get("objectGUID")
        .and_then(|v| v.first())
        .map(|b| b.iter().map(|x| format!("\\{x:02x}")).collect())
        .ok_or("The DC gave no objectGUID for this user.")?;
    Ok((guid, health::attr_ci(&user, "msDS-ResultantPSO")))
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
/// used for the DC it is on.
pub async fn read(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> LdapResult<Report> {
    let (guid, pso) = find(conn, base_dn, username).await?;
    let rules = rules(conn, base_dn, &pso).await;
    let (dcs, here) = all_dcs(conn, base_dn).await?;
    let mut answers = ask_others(server, &dcs, here, base_dn, &guid, Task::Read).await;
    if let Some(i) = here {
        answers.insert(i, read_on(conn, base_dn, &guid).await.map(|f| f.map(|(_, h)| h)));
    }
    let read = dcs
        .into_iter()
        .enumerate()
        .map(|(i, dc)| {
            let held = answer(&mut answers, i)
                .and_then(|h| h.ok_or_else(|| "It does not have this user yet. Replication may be behind.".to_string()));
            (dc, held)
        })
        .collect();
    Ok(report(rules, read, health::now_unix()))
}

/// A DC that may still hold the user's wrong passwords, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Left {
    pub dc: String,
    pub why: String,
}

/// Do `task` on every DC but the one `conn` is on. Returns the DCs where it
/// was not done. The change that led here is already made, so a problem is
/// named, never a failure.
async fn clear_others(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, guid: &str, pso: &str, task: Task) -> Vec<Left> {
    // A policy that never locks the account does not care about the counts.
    if rules(conn, base_dn, pso).await.is_some_and(|r| r.threshold == 0) {
        return Vec::new();
    }
    let (dcs, here) = match all_dcs(conn, base_dn).await {
        Ok(found) => found,
        Err(why) => return vec![Left { dc: "the other DCs".to_string(), why }],
    };
    let mut answers = ask_others(server, &dcs, here, base_dn, guid, task).await;
    // A DC that does not have the user yet has no wrong passwords for them.
    let others = dcs.into_iter().enumerate().filter(|(i, _)| Some(*i) != here);
    others.filter_map(|(i, dc)| answer(&mut answers, i).err().map(|why| Left { dc: dc.name, why })).collect()
}

/// Unlock the user on the DC `conn` is on, then clear every other DC's count
/// of wrong passwords: an unlock is copied to them, but their counts stay, and
/// the next wrong password there would lock the account again. Returns the
/// user's DN and the DCs where that was not done.
pub async fn unlock(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> LdapResult<(String, Vec<Left>)> {
    let dn = ldap::unlock_user(conn, base_dn, username).await?;
    let left = match find(conn, base_dn, username).await {
        Ok((guid, pso)) => clear_others(server, conn, base_dn, &guid, &pso, Task::Unlock).await,
        Err(why) => vec![Left { dc: "the other DCs".to_string(), why }],
    };
    Ok((dn, left))
}

/// Start every DC's count of wrong passwords again after a password reset,
/// which Samba does not do itself: what is left of the old password's would
/// otherwise still count. An account that is locked stays so, until someone
/// unlocks it. Returns the DCs where that was not done.
pub async fn start_again(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> Vec<Left> {
    let here = async {
        let (guid, pso) = find(conn, base_dn, username).await?;
        let held = read_on(conn, base_dn, &guid).await?;
        if let Some((dn, h)) = &held
            && !h.locked
            && h.count > 0
        {
            ldap::clear_lockout(conn, dn).await?;
        }
        LdapResult::Ok((guid, pso, held.is_some_and(|(_, h)| h.locked)))
    };
    match here.await {
        // Unlocking clears the counts.
        Ok((_, _, true)) => Vec::new(),
        Ok((guid, pso, false)) => clear_others(server, conn, base_dn, &guid, &pso, Task::StartAgain).await,
        Err(why) => vec![Left { dc: "the DCs".to_string(), why }],
    }
}

/// "TESTDC2 and TESTDC3".
pub fn names(left: &[Left]) -> String {
    crate::samba_version::join_and(&left.iter().map(|l| l.dc.as_str()).collect::<Vec<_>>())
}

/// What to tell the admin when some DCs were not cleared. `done` is what was:
/// "ann is unlocked".
pub fn left_over(done: &str, left: &[Left]) -> String {
    let why: Vec<String> = left.iter().map(|l| format!("{}: {}", l.dc, l.why)).collect();
    format!(
        "{done}, but EasyDC could not clear the count of wrong passwords on {}. The ones counted there may still lock the \
         account. Once that is fixed, open the user's Password tab to check, and use Unlock if it says so. {}",
        names(left),
        why.join(" ")
    )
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
        assert!(ask(&server, &down, "DC=lab,DC=test", "\\00", Task::Unlock).await.unwrap_err().contains("turned the connection away"));
        let nameless = DcInfo { dns_host_name: String::new(), ..dc("DC2") };
        assert!(ask(&server, &nameless, "DC=lab,DC=test", "\\00", Task::Read).await.unwrap_err().contains("no DNS name"));
    }

    #[test]
    fn a_reset_clears_a_count_but_never_unlocks() {
        let counted = Held { count: 2, ..Held::default() };
        let locked = Held { count: 3, locked: true, ..Held::default() };
        let locked_elsewhere = Held { locked: true, ..Held::default() };
        let clears = |t: Task| [Held::default(), counted, locked, locked_elsewhere].map(|h| t.clears(&h));
        assert_eq!(clears(Task::Read), [false; 4]);
        assert_eq!(clears(Task::StartAgain), [false, true, false, false]);
        assert_eq!(clears(Task::Unlock), [false, true, true, true]);
    }

    #[test]
    fn the_message_names_each_dc_that_was_not_cleared() {
        let left = [Left { dc: "DC2".into(), why: "No answer.".into() }, Left { dc: "DC3".into(), why: "Refused.".into() }];
        let m = left_over("ann is unlocked", &left);
        assert!(m.starts_with("ann is unlocked, but"), "{m}");
        assert!(m.contains("wrong passwords on DC2 and DC3.") && m.ends_with("DC2: No answer. DC3: Refused."), "{m}");
    }

    #[test]
    fn without_the_policy_a_count_is_never_called_over() {
        let r = report(None, vec![(dc("DC1"), Ok(Held { count: 2, last_bad: NOW - 90_000, ..Held::default() }))], NOW);
        assert!(!r.dcs[0].over);
    }
}
