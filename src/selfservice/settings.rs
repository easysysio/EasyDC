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
    pub changed_by: String,
    pub changed_at: i64,
}

impl Settings {
    /// The server, signing in as the limited account instead of EasyDC's.
    pub fn limited(&self, server: &Server) -> Server {
        Server { bind_dn: self.bind_dn.clone(), bind_password: self.bind_password.clone(), ..server.clone() }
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
            changed_at    INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn load(pool: &SqlitePool, server_id: i64) -> Option<Settings> {
    let row = sqlx::query(
        "SELECT enabled, bind_dn, bind_password, ous, ssh_keys, changed_by, changed_at FROM self_service WHERE server_id = ?",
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
    })
}

pub async fn save(pool: &SqlitePool, s: &Settings) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO self_service (server_id, enabled, bind_dn, bind_password, ous, ssh_keys, changed_by, changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (server_id) DO UPDATE SET enabled = excluded.enabled, bind_dn = excluded.bind_dn,
             bind_password = excluded.bind_password, ous = excluded.ous, ssh_keys = excluded.ssh_keys,
             changed_by = excluded.changed_by, changed_at = excluded.changed_at",
    )
    .bind(s.server_id)
    .bind(s.enabled as i64)
    .bind(&s.bind_dn)
    .bind(&s.bind_password)
    .bind(s.ous.join("\n"))
    .bind(s.ssh_keys as i64)
    .bind(&s.changed_by)
    .bind(s.changed_at)
    .execute(pool)
    .await?;
    Ok(())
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

/// The user named by a DN, a user principal name or an account name.
pub async fn find_account(conn: &mut ldap3::Ldap, base_dn: &str, text: &str) -> LdapResult<Option<Account>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let users = "(objectClass=user)(!(objectClass=computer))";
    let (base, scope, filter) = if text.contains('=') {
        (text, Scope::Base, format!("(&{users})"))
    } else {
        let t = ldap_escape(text);
        (base_dn, Scope::Subtree, format!("(&{users}(|(sAMAccountName={t})(userPrincipalName={t})))"))
    };
    let found = conn
        .with_timeout(OP_TIMEOUT)
        .search(base, scope, &filter, vec!["sAMAccountName", "objectSid", "userAccountControl"])
        .await
        .map_err(ldap::ldap_err)?;
    // A DN that is not there is "no such object", not an error to show.
    let Ok((entries, _)) = found.success() else { return Ok(None) };
    Ok(entries.into_iter().next().map(SearchEntry::construct).and_then(|e| {
        let sid = e.bin_attrs.get("objectSid").and_then(|v| v.first()).cloned()
            .or_else(|| e.attrs.get("objectSid").and_then(|v| v.first()).map(|s| s.as_bytes().to_vec()))?;
        let uac: i64 = ldap::attr(&e, "userAccountControl").parse().unwrap_or(0);
        Some(Account { name: ldap::attr(&e, "sAMAccountName"), disabled: uac & 0x2 != 0, sid, dn: e.dn })
    }))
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
}

/// The settings to save, and, if they cannot be turned on yet, why not.
#[derive(Debug)]
pub struct Checked {
    pub settings: Settings,
    pub not_on: Option<String>,
}

/// Check the admin's choice with EasyDC's own connection `conn`. What would
/// make the account unsafe stops it being saved at all; what only stops
/// self-service working (rights not given yet) saves it turned off.
pub async fn check(conn: &mut ldap::Conn, base_dn: &str, server: &Server, saved: Option<&Settings>, c: &Choice) -> LdapResult<Checked> {
    let account = find_account(conn, base_dn, &c.account)
        .await?
        .ok_or_else(|| format!("There is no user {} in the domain.", c.account.trim()))?;
    if let Some(main) = find_account(conn, base_dn, &server.bind_dn).await?
        && main.dn.eq_ignore_ascii_case(&account.dn)
    {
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

    let known: Vec<String> = ldap::list_ous_tree(conn, base_dn).await?.into_iter().map(|o| o.dn).collect();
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

    let settings = Settings {
        server_id: server.id,
        enabled: false,
        bind_dn: account.dn.clone(),
        bind_password: password,
        ous,
        ssh_keys: c.ssh_keys,
        ..Default::default()
    };

    // The password, on the DC EasyDC is using now.
    let limited = settings.limited(server);
    let url = conn.url(server);
    let mut as_account = ldap::connect_url(&limited, &url, None).await.map_err(|e| {
        e.replace("the bind DN or its password is wrong. Check both with the Edit button on this server's card on the Servers page.", &format!("the password of {} is wrong.", account.name))
    })?;
    let _ = as_account.unbind().await;

    let not_on = if c.enabled { not_ready(conn, base_dn, server, &settings, &account).await? } else { None };
    Ok(Checked { settings: Settings { enabled: c.enabled && not_on.is_none(), ..settings }, not_on })
}

/// Why self-service cannot be turned on with these settings, if anything.
async fn not_ready(conn: &mut ldap3::Ldap, base_dn: &str, server: &Server, s: &Settings, account: &Account) -> LdapResult<Option<String>> {
    if !server.ldap_url.to_ascii_lowercase().starts_with("ldaps://") {
        return Ok(Some(
            "The server's address starts with ldap://. People's passwords go to the DC, so self-service needs ldaps://: \
             change it with the Edit button on this server's card on the Servers page."
                .into(),
        ));
    }
    if s.ous.is_empty() {
        return Ok(Some("Choose at least one OU whose users may use self-service.".into()));
    }
    let missing = missing_rights(conn, base_dn, s, account).await?;
    if !missing.ous.is_empty() {
        return Ok(Some(format!(
            "{} cannot yet change {} for the users in {}. Use \"Give it these rights\" below, then turn it on.",
            account.name,
            missing_what(s),
            missing.ous.join(", ")
        )));
    }
    if missing.policies {
        return Ok(Some(format!(
            "{} cannot yet read the password policies for groups and users, so it would not know their lockout limits. \
             Use \"Give it these rights\" below, then turn it on.",
            account.name
        )));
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
            changed_by: "admin".into(),
            changed_at: 5,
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
            bind_password: "admin-secret".into(),
            skip_tls: true,
        };
        let s = Settings { bind_dn: "CN=ss".into(), bind_password: "ss-secret".into(), ..Default::default() };
        let l = s.limited(&server);
        assert_eq!((l.bind_dn.as_str(), l.bind_password.as_str()), ("CN=ss", "ss-secret"));
        assert_eq!((l.id, l.ldap_url.as_str(), l.skip_tls), (3, "ldaps://dc1.lab.test", true));
    }
}
