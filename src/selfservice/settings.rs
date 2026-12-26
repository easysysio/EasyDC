//! Self-service's settings for one domain, and the checks an admin's choice
//! must pass before people can use it.
//!
//! Each domain has its own limited account: it may write phone, mobile,
//! office and (if turned on) SSH keys on users in the OUs the admin chose,
//! and nothing more. A password change needs no right of its own: with the
//! old password, AD lets anyone send one.

use ldap3::{Scope, SearchEntry};
use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::delegation::{self, SELF_SERVICE_DETAILS, SELF_SERVICE_KEYS, SELF_SERVICE_POLICIES};
use crate::fsmo::Partitions;
use crate::ldap::{self, ldap_escape, LdapResult, Powerful, OP_TIMEOUT};
use crate::models::Server;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Settings {
    pub server_id: i64,
    pub enabled: bool,
    /// The limited account's DN.
    pub bind_dn: String,
    #[serde(skip_serializing)]
    pub bind_password: String,
    /// Users in these OUs, and the OUs inside them, may use self-service.
    pub ous: Vec<String>,
    pub ssh_keys: bool,
    /// Whether admin accounts may sign in too, for their password and
    /// details. Never for SSH keys.
    pub admins: bool,
    pub changed_by: String,
    pub changed_at: i64,
    /// The server's address and Skip TLS when these settings were checked:
    /// people's passwords go only there.
    pub ldap_url: String,
    pub skip_tls: bool,
}

impl Settings {
    /// The server, signing in as the limited account instead of EasyDC's.
    pub fn limited(&self, server: &Server) -> Server {
        Server { bind_dn: self.bind_dn.clone(), bind_password: self.bind_password.clone(), ..server.clone() }
    }

    /// Why self-service may not use the server as it is now, if it may not:
    /// its address or Skip TLS changed since these settings were checked.
    pub fn not_serving(&self, server: &Server) -> Option<&'static str> {
        if !server.ldap_url.trim().eq_ignore_ascii_case(self.ldap_url.trim()) {
            Some("the server's address changed after self-service was turned on")
        } else if server.skip_tls != self.skip_tls {
            Some("the server's Skip TLS setting changed after self-service was turned on")
        } else if !server.ldap_url.trim().to_ascii_lowercase().starts_with("ldaps://") {
            Some("the server's address starts with ldap://")
        } else {
            None
        }
    }

    /// Whether `dn` is in one of the chosen OUs, at any depth.
    pub fn covers(&self, dn: &str) -> bool {
        let dn = dn.to_ascii_lowercase();
        self.ous.iter().any(|ou| dn.ends_with(&format!(",{}", ou.to_ascii_lowercase())))
    }
}

pub async fn init(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS self_service (
            server_id     INTEGER PRIMARY KEY,
            enabled       INTEGER NOT NULL DEFAULT 0,
            bind_dn       TEXT NOT NULL DEFAULT '',
            bind_password TEXT NOT NULL DEFAULT '',
            ous           TEXT NOT NULL DEFAULT '',
            ssh_keys      INTEGER NOT NULL DEFAULT 0,
            changed_by    TEXT NOT NULL DEFAULT '',
            changed_at    INTEGER NOT NULL DEFAULT 0,
            ldap_url      TEXT NOT NULL DEFAULT '',
            skip_tls      INTEGER NOT NULL DEFAULT 0,
            admins        INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;
    // Tables from test builds of 0.10.0 had none of these.
    let _ = sqlx::query("ALTER TABLE self_service ADD COLUMN ldap_url TEXT NOT NULL DEFAULT ''").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE self_service ADD COLUMN skip_tls INTEGER NOT NULL DEFAULT 0").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE self_service ADD COLUMN admins INTEGER NOT NULL DEFAULT 0").execute(pool).await;
    Ok(())
}

pub async fn load(pool: &SqlitePool, server_id: i64) -> Option<Settings> {
    let row = sqlx::query(
        "SELECT enabled, bind_dn, bind_password, ous, ssh_keys, changed_by, changed_at, ldap_url, skip_tls, admins
         FROM self_service WHERE server_id = ?",
    )
    .bind(server_id)
    .fetch_optional(pool)
    .await
    .ok()??;
    let ous: String = row.get("ous");
    Some(Settings {
        server_id,
        enabled: row.get::<i64, _>("enabled") != 0,
        bind_dn: row.get("bind_dn"),
        bind_password: row.get("bind_password"),
        ous: ous.lines().map(str::to_string).filter(|o| !o.is_empty()).collect(),
        ssh_keys: row.get::<i64, _>("ssh_keys") != 0,
        changed_by: row.get("changed_by"),
        changed_at: row.get("changed_at"),
        ldap_url: row.get("ldap_url"),
        skip_tls: row.get::<i64, _>("skip_tls") != 0,
        admins: row.get::<i64, _>("admins") != 0,
    })
}

pub async fn save(pool: &SqlitePool, s: &Settings) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO self_service (server_id, enabled, bind_dn, bind_password, ous, ssh_keys, changed_by, changed_at, ldap_url, skip_tls, admins)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (server_id) DO UPDATE SET enabled = excluded.enabled, bind_dn = excluded.bind_dn,
             bind_password = excluded.bind_password, ous = excluded.ous, ssh_keys = excluded.ssh_keys,
             changed_by = excluded.changed_by, changed_at = excluded.changed_at,
             ldap_url = excluded.ldap_url, skip_tls = excluded.skip_tls, admins = excluded.admins",
    )
    .bind(s.server_id)
    .bind(s.enabled as i64)
    .bind(&s.bind_dn)
    .bind(&s.bind_password)
    .bind(s.ous.join("\n"))
    .bind(s.ssh_keys as i64)
    .bind(&s.changed_by)
    .bind(s.changed_at)
    .bind(&s.ldap_url)
    .bind(s.skip_tls as i64)
    .bind(s.admins as i64)
    .execute(pool)
    .await?;
    Ok(())
}

/// `dn` after `old` became `new`, when it is `old` or in it.
fn moved(dn: &str, old: &str, new: &str) -> Option<String> {
    if dn.eq_ignore_ascii_case(old) {
        return Some(new.to_string());
    }
    let at = dn.len().checked_sub(old.len() + 1)?;
    let (inside, rest) = (dn.get(..at)?, dn.get(at..)?);
    let parent = rest.strip_prefix(',')?;
    (parent.eq_ignore_ascii_case(old) && !inside.ends_with('\\')).then(|| format!("{inside},{new}"))
}

/// EasyDC renamed or moved `old` to `new`: the chosen OUs and self-service's
/// account are saved as DNs, which change with it. Without this, everyone in
/// a renamed OU would be turned away.
pub async fn follow(pool: &SqlitePool, conn: &mut ldap3::Ldap, server_id: i64, old: &str, new: &str) {
    let Some(s) = load(pool, server_id).await else { return };
    if !s.ous.iter().chain([&s.bind_dn]).any(|dn| moved(dn, old, new).is_some()) {
        return;
    }
    // As the DC writes it, which is what users' DNs are compared with.
    let read = conn.with_timeout(OP_TIMEOUT).search(new, Scope::Base, "(objectClass=*)", vec!["1.1"]).await;
    let new = match read.map(|r| r.0.into_iter().next().map(SearchEntry::construct)) {
        Ok(Some(e)) => e.dn,
        _ => new.to_string(),
    };
    let now = |dn: &String| moved(dn, old, &new).unwrap_or_else(|| dn.clone());
    let ous: Vec<String> = s.ous.iter().map(now).collect();
    let saved = sqlx::query("UPDATE self_service SET bind_dn = ?, ous = ? WHERE server_id = ?")
        .bind(now(&s.bind_dn))
        .bind(ous.join("\n"))
        .bind(server_id)
        .execute(pool)
        .await;
    if let Err(e) = saved {
        tracing::warn!("self-service: its settings still name {old}, which is {new} now: {e}");
    }
}

/// When the server is removed from EasyDC.
pub async fn forget(pool: &SqlitePool, server_id: i64) {
    let _ = sqlx::query("DELETE FROM self_service WHERE server_id = ?").bind(server_id).execute(pool).await;
}

// ── the account ──────────────────────────────────────────────────────────────

/// A user account, as found by EasyDC's own bind account.
#[derive(Debug, Clone)]
pub struct Account {
    pub dn: String,
    pub name: String,
    pub sid: Vec<u8>,
    pub disabled: bool,
}

/// For `name@domain`, the name, when the domain is this one, by its DNS name
/// or its short one: AD takes that for an account with no user principal
/// name too, such as Samba's built-in Administrator.
fn implicit_name<'a>(text: &'a str, base_dn: &str) -> Option<&'a str> {
    let (name, domain) = text.rsplit_once('@')?;
    (!name.is_empty() && (!domain.contains('.') || domain.eq_ignore_ascii_case(&ldap::base_dn_to_domain(base_dn)))).then_some(name)
}

/// The user named by a DN, a user principal name, `name@domain`, or an
/// account name with or without its domain (`LAB\name`). None when there is
/// no such user; a search that failed is an error.
pub async fn find_account(conn: &mut ldap3::Ldap, base_dn: &str, text: &str) -> LdapResult<Option<Account>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let users = "(objectClass=user)(!(objectClass=computer))";
    let (base, scope, filter) = if text.contains('=') {
        (text, Scope::Base, format!("(&{users})"))
    } else {
        let name = text.rsplit_once('\\').map_or(text, |(_, n)| n);
        let t = ldap_escape(name);
        let also = implicit_name(name, base_dn).map(|n| format!("(sAMAccountName={})", ldap_escape(n))).unwrap_or_default();
        (base_dn, Scope::Subtree, format!("(&{users}(|(sAMAccountName={t})(userPrincipalName={t}){also}))"))
    };
    let found = conn
        .with_timeout(OP_TIMEOUT)
        .search(base, scope, &filter, vec!["sAMAccountName", "userPrincipalName", "objectSid", "userAccountControl"])
        .await
        .map_err(ldap::ldap_err)?;
    // A DN that is not there is "no such object" (32), and text that only
    // looks like one is "invalid DN" (34): not errors to show.
    if matches!(found.1.rc, 32 | 34) {
        return Ok(None);
    }
    let (entries, _) = found.success().map_err(ldap::ldap_err)?;
    let mut entries: Vec<SearchEntry> = entries.into_iter().map(SearchEntry::construct).collect();
    // A user principal name is that account's, whatever another is called.
    if let Some(i) = entries.iter().position(|e| text.contains('@') && ldap::attr(e, "userPrincipalName").eq_ignore_ascii_case(text)) {
        entries.swap(0, i);
    }
    Ok(entries.into_iter().next().and_then(|e| {
        let sid = e.bin_attrs.get("objectSid").and_then(|v| v.first()).cloned()
            .or_else(|| e.attrs.get("objectSid").and_then(|v| v.first()).map(|s| s.as_bytes().to_vec()))?;
        let uac: i64 = ldap::attr(&e, "userAccountControl").parse().unwrap_or(0);
        Some(Account { name: ldap::attr(&e, "sAMAccountName"), disabled: uac & 0x2 != 0, sid, dn: e.dn })
    }))
}

/// The account EasyDC itself signs in with, which self-service must never
/// touch. Not finding it is an error: it cannot be told from the others then.
pub async fn own_account(conn: &mut ldap3::Ldap, base_dn: &str, server: &Server) -> LdapResult<Account> {
    find_account(conn, base_dn, &server.bind_dn).await?.ok_or_else(|| {
        format!(
            "EasyDC could not find the account it signs in with, {}, in the domain, so self-service could not keep people out of it. \
             Write that account as its DN, with the Edit button on this server's card on the Servers page.",
            server.bind_dn.trim()
        )
    })
}

/// The account and its groups' SIDs, which rights may be given to.
async fn token(conn: &mut ldap3::Ldap, account: &Account) -> Vec<Vec<u8>> {
    let mut sids = vec![account.sid.clone()];
    if let Ok(r) = conn.with_timeout(OP_TIMEOUT).search(&account.dn, Scope::Base, "(objectClass=*)", vec!["tokenGroups"]).await
        && let Ok((entries, _)) = r.success()
        && let Some(e) = entries.into_iter().next().map(SearchEntry::construct)
    {
        sids.extend(e.bin_attrs.get("tokenGroups").cloned().unwrap_or_default());
        sids.extend(e.attrs.get("tokenGroups").into_iter().flatten().map(|s| s.as_bytes().to_vec()));
    }
    sids
}

// ── what the page asks for, and checking it ──────────────────────────────────

/// What the admin sent.
#[derive(Debug, Default, Clone)]
pub struct Choice {
    pub enabled: bool,
    pub account: String,
    pub password: String,
    pub ous: Vec<String>,
    pub ssh_keys: bool,
    pub admins: bool,
}

/// The settings to save, and, if something is not ready, what: when it
/// was on and only rights are missing, it stays on; otherwise it is off.
#[derive(Debug)]
pub struct Checked {
    pub settings: Settings,
    pub not_on: Option<String>,
}

/// Why self-service cannot be on with some settings.
#[derive(Debug, PartialEq)]
enum NotReady {
    /// It must not be on: people's passwords or their accounts would not be safe.
    Never(String),
    /// The account lacks rights: people can sign in and change their
    /// password, but not all their details yet.
    Rights(String),
}

/// Where self-service's users may be: the built-in Users container, which
/// is not an OU but holds everyone in many small domains, and the OUs.
pub async fn places(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<Vec<ldap::LdapOuNode>> {
    let res = conn
        .with_timeout(ldap::OP_TIMEOUT)
        .search(&format!("CN=Users,{base_dn}"), ldap3::Scope::Base, "(objectClass=container)", vec!["cn"])
        .await
        .map_err(ldap::ldap_err)?;
    let mut all = Vec::new();
    // 32: the domain has none. The OUs can still be chosen.
    if res.1.rc != 32 {
        let (found, _) = res.success().map_err(ldap::ldap_err)?;
        all.extend(found.into_iter().map(ldap3::SearchEntry::construct).map(|e| ldap::LdapOuNode {
            dn: e.dn,
            name: "Users (built-in container)".into(),
            description: String::new(),
            depth: 0,
        }));
    }
    all.extend(ldap::list_ous_tree(conn, base_dn).await?);
    Ok(all)
}

/// Check the admin's choice with EasyDC's own connection `conn`. What would
/// make the account unsafe stops it being saved at all; what only stops
/// self-service working (rights not given yet) saves it turned off, or on
/// if it was on already.
pub async fn check(conn: &mut ldap::Conn, base_dn: &str, server: &Server, saved: Option<&Settings>, c: &Choice) -> LdapResult<Checked> {
    let account = find_account(conn, base_dn, &c.account)
        .await?
        .ok_or_else(|| format!("There is no user {} in the domain.", c.account.trim()))?;
    let main = own_account(conn, base_dn, server).await?;
    if main.dn.eq_ignore_ascii_case(&account.dn) {
        return Err(format!(
            "EasyDC itself signs in as {}. Self-service needs an account of its own, with only the rights it needs.",
            account.name
        ));
    }
    if let Some(why) = Powerful::read(conn, base_dn).await?.reason(conn, &account.dn).await? {
        return Err(format!(
            "{} {why}. Self-service needs an account with only the rights it needs, because every domain user can reach it.",
            account.name
        ));
    }
    if account.disabled {
        return Err(format!("{} is disabled. Enable it first, or choose another account.", account.name));
    }
    let password = match (c.password.as_str(), saved) {
        ("", Some(s)) if s.bind_dn.eq_ignore_ascii_case(&account.dn) && !s.bind_password.is_empty() => s.bind_password.clone(),
        ("", _) => return Err(format!("Enter the password of {}.", account.name)),
        (p, _) => p.to_string(),
    };

    let known: Vec<String> = places(conn, base_dn).await?.into_iter().map(|o| o.dn).collect();
    let mut ous: Vec<String> = Vec::new();
    for ou in &c.ous {
        let Some(dn) = known.iter().find(|k| k.eq_ignore_ascii_case(ou.trim())) else {
            return Err(format!("There is no OU {}. It may have just been renamed or deleted; reload the page.", ou.trim()));
        };
        if !ous.iter().any(|o| o.eq_ignore_ascii_case(dn)) {
            ous.push(dn.clone());
        }
    }
    let schema = Partitions::read(conn, base_dn).await.schema;
    if c.ssh_keys && !crate::sshkey::ready(conn, &schema).await? {
        return Err("The domain's schema has no SSH key attribute yet. Add it from a user's SSH keys tab first, or leave SSH keys off.".into());
    }
    if c.ssh_keys && !delegation::ssh_key_delegable(conn, base_dn).await {
        return Err(FOREIGN_SSH_KEY.into());
    }

    let settings = Settings {
        server_id: server.id,
        enabled: false,
        bind_dn: account.dn.clone(),
        bind_password: password,
        ous,
        ssh_keys: c.ssh_keys,
        admins: c.admins,
        ldap_url: server.ldap_url.trim().to_string(),
        skip_tls: server.skip_tls,
        ..Default::default()
    };

    // The password, on the DC EasyDC is using now.
    let limited = settings.limited(server);
    let url = conn.url(server);
    let mut as_account = ldap::connect_url(&limited, &url, None).await.map_err(|e| {
        e.replace("the bind DN or its password is wrong. Check both with the Edit button on this server's card on the Servers page.", &format!("the password of {} is wrong.", account.name))
    })?;
    let _ = as_account.unbind().await;

    let was_on = saved.is_some_and(|s| s.enabled);
    let not_ready = if c.enabled { not_ready(conn, base_dn, server, &settings, &account).await? } else { None };
    let enabled = c.enabled
        && match &not_ready {
            None => true,
            Some(NotReady::Rights(_)) => was_on,
            Some(NotReady::Never(_)) => false,
        };
    let not_on = not_ready.map(|n| match n {
        NotReady::Never(why) | NotReady::Rights(why) => why,
    });
    Ok(Checked { settings: Settings { enabled, ..settings }, not_on })
}

pub const FOREIGN_SSH_KEY: &str = "The domain's sshPublicKey attribute came from another schema file than EasyDC's, \
     so EasyDC cannot give self-service the right to change it. Leave SSH keys off.";

/// Why self-service cannot be turned on with these settings, if anything.
async fn not_ready(conn: &mut ldap3::Ldap, base_dn: &str, server: &Server, s: &Settings, account: &Account) -> LdapResult<Option<NotReady>> {
    if !server.ldap_url.to_ascii_lowercase().starts_with("ldaps://") {
        return Ok(Some(NotReady::Never(
            "The server's address starts with ldap://. People's passwords go to the DC, so self-service needs ldaps://: \
             change it with the Edit button on this server's card on the Servers page."
                .into(),
        )));
    }
    if s.ous.is_empty() {
        return Ok(Some(NotReady::Never("Choose at least one OU whose users may use self-service.".into())));
    }
    if ldap::get_password_policy(conn, base_dn).await?.lockout_threshold == 1 {
        return Ok(Some(NotReady::Never(
            "The domain locks an account after one wrong password, so self-service could not try any password without locking it. \
             Raise the lockout threshold in the domain's password policy first."
                .into(),
        )));
    }
    let missing = missing_rights(conn, base_dn, s, account).await?;
    if !missing.ous.is_empty() {
        return Ok(Some(NotReady::Rights(format!(
            "{} cannot yet change {} for the users in {}. Use \"Give it these rights\" below, then turn it on.",
            account.name,
            missing_what(s),
            missing.ous.join(", ")
        ))));
    }
    if missing.policies {
        return Ok(Some(NotReady::Rights(format!(
            "{} cannot yet read the password policies for groups and users, so it would not know their lockout limits. \
             Use \"Give it these rights\" below, then turn it on.",
            account.name
        ))));
    }
    Ok(None)
}

/// What the account still needs.
#[derive(Debug, Default, Serialize)]
pub struct Missing {
    /// The chosen OUs where it cannot yet change the details (and keys).
    pub ous: Vec<String>,
    /// Whether it cannot yet read the password policies for groups and users.
    pub policies: bool,
}

impl Missing {
    pub fn any(&self) -> bool {
        !self.ous.is_empty() || self.policies
    }
}

fn pso_container(base_dn: &str) -> String {
    format!("{},{base_dn}", ldap::PSO_CONTAINER)
}

fn missing_what(s: &Settings) -> &'static str {
    if s.ssh_keys { "phone, mobile, office and SSH keys" } else { "phone, mobile and office" }
}

/// Where the account, or a group it is in, has not been given self-service's
/// tasks.
pub async fn missing_rights(conn: &mut ldap3::Ldap, base_dn: &str, s: &Settings, account: &Account) -> LdapResult<Missing> {
    let sids = token(conn, account).await;
    let policies = !delegation::has_task(conn, &pso_container(base_dn), &sids, SELF_SERVICE_POLICIES).await?;
    let mut missing = Vec::new();
    for ou in &s.ous {
        let mut has = delegation::has_task(conn, ou, &sids, SELF_SERVICE_DETAILS).await?;
        if has && s.ssh_keys {
            has = delegation::has_task(conn, ou, &sids, SELF_SERVICE_KEYS).await?;
        }
        if !has {
            missing.push(ou.clone());
        }
    }
    Ok(Missing { ous: missing, policies })
}

/// The settings without the chosen OUs that are no longer there, and those:
/// renamed or deleted outside EasyDC. `places` is what [`places`] found.
pub fn still_there(s: &Settings, places: &[ldap::LdapOuNode]) -> (Settings, Vec<String>) {
    let (ous, gone) = s.ous.iter().cloned().partition(|ou| places.iter().any(|p| p.dn.eq_ignore_ascii_case(ou)));
    (Settings { ous, ..s.clone() }, gone)
}

/// A right self-service's account was given and no longer needs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Unneeded {
    pub place: String,
    #[serde(skip)]
    pub task: &'static str,
    /// "change phone, mobile and office", for the page.
    pub may: &'static str,
}

/// Whether the settings still need a task on a place. An OU inside a chosen
/// one has the same users in it, so a right set there is not too much.
fn needs(s: &Settings, place: &str, task: &str) -> bool {
    let chosen = s.ous.iter().any(|ou| ou.eq_ignore_ascii_case(place)) || s.covers(place);
    match task {
        SELF_SERVICE_KEYS => chosen && s.ssh_keys,
        SELF_SERVICE_POLICIES => !s.ous.is_empty(),
        _ => chosen,
    }
}

/// The rights given to the account itself that the saved settings do not
/// need: on an OU no longer ticked, or for SSH keys no longer allowed.
pub async fn unneeded_rights(conn: &mut ldap3::Ldap, base_dn: &str, s: &Settings, account: &Account) -> LdapResult<Vec<Unneeded>> {
    let given = delegation::self_service_rights(conn, base_dn, &account.sid).await?;
    Ok(given
        .into_iter()
        .filter(|(place, task)| !needs(s, place, task))
        .map(|(place, task)| Unneeded {
            place,
            task,
            may: match task {
                SELF_SERVICE_KEYS => "change users' SSH keys",
                SELF_SERVICE_POLICIES => "read the password policies for groups and users",
                _ => "change users' phone, mobile and office",
            },
        })
        .collect())
}

/// Take those rights away again. Returns what was taken, as "right on place".
pub async fn revoke_unneeded(conn: &mut ldap3::Ldap, base_dn: &str, s: &Settings, account: &Account) -> LdapResult<Vec<String>> {
    let mut taken = Vec::new();
    for u in unneeded_rights(conn, base_dn, s, account).await? {
        match delegation::revoke_task_from_account(conn, &u.place, &account.sid, u.task).await {
            Ok(true) => taken.push(format!("{} on {}", u.may, u.place)),
            Ok(false) => {}
            Err(e) if taken.is_empty() => return Err(e),
            Err(e) => return Err(format!("Only part of the rights were taken away ({}): {e}", taken.join("; "))),
        }
    }
    Ok(taken)
}

/// Give the account self-service's tasks on each OU it lacks them on, and
/// the right to read the password policies. Returns the places changed.
pub async fn grant(conn: &mut ldap3::Ldap, base_dn: &str, s: &Settings, account: &Account) -> LdapResult<Vec<String>> {
    let sids = token(conn, account).await;
    let mut changed = Vec::new();
    let container = pso_container(base_dn);
    if !delegation::has_task(conn, &container, &sids, SELF_SERVICE_POLICIES).await? {
        delegation::grant_task_to_account(conn, base_dn, &container, &account.sid, &account.name, SELF_SERVICE_POLICIES).await?;
        changed.push(container);
    }
    for ou in &s.ous {
        let mut keys: Vec<&str> = vec![SELF_SERVICE_DETAILS];
        if s.ssh_keys {
            keys.push(SELF_SERVICE_KEYS);
        }
        for key in keys {
            if !delegation::has_task(conn, ou, &sids, key).await? {
                delegation::grant_task_to_account(conn, base_dn, ou, &account.sid, &account.name, key).await?;
                if !changed.contains(ou) {
                    changed.push(ou.clone());
                }
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        init(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn settings_are_saved_and_read_back() {
        let pool = pool().await;
        assert_eq!(load(&pool, 1).await, None);
        let s = Settings {
            server_id: 1,
            enabled: true,
            bind_dn: "CN=ss,OU=Service,DC=lab,DC=test".into(),
            bind_password: "pw".into(),
            ous: vec!["OU=Staff,DC=lab,DC=test".into(), "OU=Lab,DC=lab,DC=test".into()],
            ssh_keys: true,
            admins: true,
            changed_by: "admin".into(),
            changed_at: 5,
            ldap_url: "ldaps://dc1.lab.test".into(),
            skip_tls: true,
        };
        save(&pool, &s).await.unwrap();
        assert_eq!(load(&pool, 1).await, Some(s.clone()));
        let off = Settings { enabled: false, ous: Vec::new(), ..s };
        save(&pool, &off).await.unwrap();
        assert_eq!(load(&pool, 1).await, Some(off));
        forget(&pool, 1).await;
        assert_eq!(load(&pool, 1).await, None);
    }

    #[test]
    fn passwords_go_only_to_the_address_that_was_checked() {
        let server = Server {
            id: 3,
            name: "LAB".into(),
            ldap_url: "ldaps://dc1.lab.test".into(),
            bind_dn: String::new(),
            bind_password: String::new(),
            skip_tls: false,
        };
        let s = Settings { ldap_url: "ldaps://dc1.lab.test".into(), ..Default::default() };
        assert_eq!(s.not_serving(&server), None);
        let moved = Server { ldap_url: "ldaps://evil.example".into(), ..server.clone() };
        assert!(s.not_serving(&moved).unwrap().contains("address changed"));
        let skip = Server { skip_tls: true, ..server.clone() };
        assert!(s.not_serving(&skip).unwrap().contains("Skip TLS"));
        let plain = Settings { ldap_url: "ldap://dc1.lab.test".into(), ..Default::default() };
        assert!(plain.not_serving(&Server { ldap_url: "ldap://dc1.lab.test".into(), ..server.clone() }).unwrap().contains("ldap://"));
        assert!(Settings::default().not_serving(&server).is_some(), "saved before the address was kept");
    }

    #[test]
    fn a_name_at_this_domain_is_an_account_name_too() {
        let base = "DC=lab,DC=test";
        assert_eq!(implicit_name("administrator@LAB.test", base), Some("administrator"));
        assert_eq!(implicit_name("administrator@LAB", base), Some("administrator"));
        assert_eq!(implicit_name("ann@example.com", base), None, "only a stored user principal name can be that");
        assert_eq!((implicit_name("ann", base), implicit_name("@lab.test", base)), (None, None));
    }

    #[test]
    fn a_dn_moves_with_what_it_is_in() {
        let (old, new) = ("OU=Staff,DC=lab,DC=test", "OU=Employees,DC=lab,DC=test");
        assert_eq!(moved("ou=staff,dc=lab,dc=test", old, new).as_deref(), Some(new));
        assert_eq!(moved("OU=Sales,OU=Staff,DC=lab,DC=test", old, new).as_deref(), Some("OU=Sales,OU=Employees,DC=lab,DC=test"));
        for other in ["OU=OtherStaff,DC=lab,DC=test", "DC=lab,DC=test", "OU=Lab,DC=lab,DC=test", r"CN=a\,OU=Staff,DC=lab,DC=test", ""] {
            assert_eq!(moved(other, old, new), None, "{other}");
        }
        assert_eq!(moved("OU=é,OU=Staff,DC=lab,DC=test", old, new).as_deref(), Some("OU=é,OU=Employees,DC=lab,DC=test"));
    }

    #[test]
    fn rights_are_needed_only_where_the_settings_say() {
        let mut s = Settings { ous: vec!["OU=Staff,DC=lab,DC=test".into()], ssh_keys: true, ..Default::default() };
        let (staff, below, users) = ("ou=staff,DC=lab,DC=test", "OU=Sales,OU=Staff,DC=lab,DC=test", "CN=Users,DC=lab,DC=test");
        let pso = "CN=Password Settings Container,CN=System,DC=lab,DC=test";
        assert!(needs(&s, staff, SELF_SERVICE_DETAILS) && needs(&s, below, SELF_SERVICE_KEYS) && needs(&s, pso, SELF_SERVICE_POLICIES));
        assert!(!needs(&s, users, SELF_SERVICE_DETAILS) && !needs(&s, users, SELF_SERVICE_KEYS));
        s.ssh_keys = false;
        assert!(needs(&s, staff, SELF_SERVICE_DETAILS) && !needs(&s, staff, SELF_SERVICE_KEYS));
        s.ous.clear();
        assert!(!needs(&s, pso, SELF_SERVICE_POLICIES) && !needs(&s, staff, SELF_SERVICE_DETAILS));
    }

    #[test]
    fn an_ou_that_is_gone_is_told_from_the_others() {
        let node = |dn: &str| ldap::LdapOuNode { dn: dn.into(), name: String::new(), description: String::new(), depth: 0 };
        let s = Settings { ous: vec!["OU=Staff,DC=lab,DC=test".into(), "OU=Old,DC=lab,DC=test".into()], ..Default::default() };
        let (here, gone) = still_there(&s, &[node("ou=staff,DC=lab,DC=test")]);
        assert_eq!((here.ous, gone), (vec!["OU=Staff,DC=lab,DC=test".to_string()], vec!["OU=Old,DC=lab,DC=test".to_string()]));
    }

    #[test]
    fn only_users_inside_a_chosen_ou_are_covered() {
        let s = Settings { ous: vec!["OU=Staff,DC=lab,DC=test".into()], ..Default::default() };
        assert!(s.covers("CN=Ann,OU=Staff,DC=lab,DC=test"));
        assert!(s.covers("cn=ann,ou=sales,ou=staff,dc=lab,dc=test"));
        assert!(!s.covers("OU=Staff,DC=lab,DC=test"), "the OU itself is not a user in it");
        assert!(!s.covers("CN=Bob,OU=OtherStaff,DC=lab,DC=test"));
        assert!(!s.covers("CN=Administrator,CN=Users,DC=lab,DC=test"));
    }

    #[test]
    fn the_limited_server_signs_in_as_the_limited_account() {
        let server = Server {
            id: 3,
            name: "LAB".into(),
            ldap_url: "ldaps://dc1.lab.test".into(),
            bind_dn: "CN=Administrator".into(),
            bind_password: "x".into(),
            skip_tls: true,
        };
        let s = Settings { bind_dn: "CN=ss".into(), bind_password: "ss-secret".into(), ..Default::default() };
        let l = s.limited(&server);
        assert_eq!((l.bind_dn.as_str(), l.bind_password.as_str()), ("CN=ss", "ss-secret"));
        assert_eq!((l.id, l.ldap_url.as_str(), l.skip_tls), (3, "ldaps://dc1.lab.test", true));
    }
}
