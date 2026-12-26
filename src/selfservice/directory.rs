//! What self-service asks the domain, always as its limited account: never
//! with EasyDC's own bind account.

use std::collections::HashSet;

use ldap3::{Mod, Scope, SearchEntry};
use serde::Serialize;
use sqlx::SqlitePool;

use super::settings::{self, Settings};
use crate::ldap::{self, ldap_escape, LdapResult, PasswordPolicy, Powerful, OP_TIMEOUT};
use crate::models::Server;

/// A domain whose users may use self-service.
#[derive(Debug, Clone)]
pub struct Domain {
    pub server: Server,
    pub settings: Settings,
}

impl Domain {
    /// The server, signing in as self-service's own account.
    pub fn limited(&self) -> Server {
        self.settings.limited(&self.server)
    }

    /// The domain's DNS name, from its chosen OUs: `lab.test` from
    /// `OU=Staff,DC=lab,DC=test`.
    pub fn dns_name(&self) -> String {
        self.settings.ous.first().map(|ou| dns_from_dn(ou)).unwrap_or_default()
    }
}

pub fn dns_from_dn(dn: &str) -> String {
    dn.split(',')
        .filter_map(|p| p.trim().strip_prefix("DC=").or_else(|| p.trim().strip_prefix("dc=")))
        .collect::<Vec<_>>()
        .join(".")
        .to_lowercase()
}

/// The domains self-service is on for, and still reaches at the address it
/// was checked with.
pub async fn domains(pool: &SqlitePool) -> Vec<Domain> {
    let servers: Vec<Server> = sqlx::query_as(
        "SELECT servers.* FROM servers JOIN self_service ON self_service.server_id = servers.id
         WHERE self_service.enabled = 1 ORDER BY servers.id",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let mut out = Vec::new();
    for server in servers {
        if let Some(settings) = settings::load(pool, server.id).await
            && settings.enabled
        {
            match settings.not_serving(&server) {
                None => out.push(Domain { server, settings }),
                Some(why) => tracing::warn!("self-service is not serving {}: {why}. Save its Self-service settings again.", server.name),
            }
        }
    }
    out
}

pub async fn domain(pool: &SqlitePool, server_id: i64) -> Option<Domain> {
    domains(pool).await.into_iter().find(|d| d.server.id == server_id)
}

// ── the name someone typed ───────────────────────────────────────────────────

/// A sign-in name, in the forms Windows accepts.
#[derive(Debug, Clone, PartialEq)]
pub enum Typed {
    /// `ann`
    Plain(String),
    /// `ann@lab.test`: an account name and domain, or a user principal name.
    At(String, String),
    /// `LAB\ann`
    Down(String, String),
}

pub fn parse(typed: &str) -> Option<Typed> {
    let t = typed.trim();
    if t.is_empty() || t.len() > 256 || t.chars().any(|c| c.is_control()) {
        return None;
    }
    if let Some((domain, name)) = t.split_once('\\') {
        return (!domain.is_empty() && !name.is_empty() && !name.contains('\\'))
            .then(|| Typed::Down(domain.to_string(), name.to_string()));
    }
    if let Some((name, domain)) = t.rsplit_once('@') {
        return (!name.is_empty() && !domain.is_empty()).then(|| Typed::At(name.to_string(), domain.to_lowercase()));
    }
    Some(Typed::Plain(t.to_string()))
}

/// The domains a name may be in, and the filter that finds it there; and
/// why a domain could not be asked, if one could not.
pub async fn candidates(domains: &[Domain], typed: &Typed) -> (Vec<(Domain, String)>, Option<String>) {
    let user = "(objectClass=user)(!(objectClass=computer))";
    let by_name = |n: &str| format!("(&{user}(sAMAccountName={}))", ldap_escape(n));
    match typed {
        // With several domains a plain name could be anyone's.
        Typed::Plain(n) if domains.len() == 1 => (vec![(domains[0].clone(), by_name(n))], None),
        Typed::Plain(_) => (Vec::new(), None),
        Typed::At(n, d) => {
            let upn = format!("(&{user}(userPrincipalName={}))", ldap_escape(&format!("{n}@{d}")));
            let found = match domains.iter().find(|x| x.dns_name() == *d) {
                Some(x) => vec![(x.clone(), format!("(&{user}(|(sAMAccountName={})(userPrincipalName={})))", ldap_escape(n), ldap_escape(&format!("{n}@{d}"))))],
                // Another suffix: a user principal name in any of them.
                None => domains.iter().map(|x| (x.clone(), upn.clone())).collect(),
            };
            (found, None)
        }
        Typed::Down(d, n) => {
            let mut out = Vec::new();
            let mut trouble = None;
            for x in domains {
                match netbios(x).await {
                    Ok(nb) if nb.eq_ignore_ascii_case(d) => out.push((x.clone(), by_name(n))),
                    Ok(_) => {}
                    Err(e) => trouble = Some(e),
                }
            }
            (out, trouble)
        }
    }
}

/// The domain's NetBIOS name, `LAB`, read once. Err when the DC could not
/// be asked, so that a name in that domain is not taken for nobody's.
async fn netbios(d: &Domain) -> LdapResult<String> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static KNOWN: Mutex<Option<HashMap<(i64, String), String>>> = Mutex::new(None);
    let key = (d.server.id, d.server.ldap_url.clone());
    if let Some(nb) = KNOWN.lock().ok().and_then(|k| k.as_ref().and_then(|m| m.get(&key).cloned())) {
        return Ok(nb);
    }
    let (mut conn, base_dn) = ldap::open(&d.limited()).await?;
    let config = crate::fsmo::Partitions::read(&mut conn, &base_dn).await.config;
    let filter = format!("(&(objectClass=crossRef)(nCName={}))", ldap_escape(&base_dn));
    let (found, _) = conn
        .with_timeout(OP_TIMEOUT)
        .search(&format!("CN=Partitions,{config}"), Scope::OneLevel, &filter, vec!["nETBIOSName"])
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    let nb = found.into_iter().next().map(|e| ldap::attr(&SearchEntry::construct(e), "nETBIOSName")).unwrap_or_default();
    if nb.is_empty() {
        return Err("Self-service could not read the domain's NetBIOS name.".into());
    }
    if let Ok(mut k) = KNOWN.lock() {
        k.get_or_insert_with(HashMap::new).insert(key, nb.clone());
    }
    Ok(nb)
}

// ── the user ─────────────────────────────────────────────────────────────────

/// A user as self-service sees them.
#[derive(Debug, Clone, Serialize, Default)]
pub struct User {
    pub dn: String,
    pub guid: String,
    /// sAMAccountName.
    pub name: String,
    pub display_name: String,
    pub upn: String,
    pub disabled: bool,
    /// Unix time the account expires; None if it does not.
    pub account_expires: Option<i64>,
    pub locked: bool,
    pub password_expired: bool,
    /// As stored: 0 means it must be changed at the next sign-in.
    pub pwd_last_set: i64,
    pub bad_pwd_count: i64,
    /// Unix time of the last wrong password on this DC; 0 if none.
    pub bad_password_time: i64,
    /// The DN of the PSO that applies, if any.
    pub pso: String,
    /// Unix time the password expires; None if it does not.
    pub expires: Option<i64>,
    pub email: String,
    pub title: String,
    pub department: String,
    pub phone: String,
    pub mobile: String,
    pub office: String,
    /// The manager's name, from their DN.
    pub manager: String,
}

impl User {
    /// Disabled, or past its expiry date: no password of it is tried.
    pub fn closed(&self, now: i64) -> bool {
        self.disabled || self.account_expires.is_some_and(|t| t <= now)
    }
}

const USER_ATTRS: [&str; 21] = [
    "objectGUID",
    "sAMAccountName",
    "displayName",
    "userPrincipalName",
    "userAccountControl",
    "msDS-User-Account-Control-Computed",
    "accountExpires",
    "pwdLastSet",
    "badPwdCount",
    "badPasswordTime",
    "lockoutTime",
    "msDS-ResultantPSO",
    "msDS-UserPasswordExpiryTimeComputed",
    "mail",
    "title",
    "department",
    "telephoneNumber",
    "mobile",
    "physicalDeliveryOfficeName",
    "manager",
    "objectClass",
];

/// Seconds between 1601 and 1970, in the 100 ns ticks AD counts in.
const EPOCH_TICKS: i64 = 116_444_736_000_000_000;

pub fn ticks_to_unix(ticks: i64) -> i64 {
    if ticks <= 0 { 0 } else { (ticks - EPOCH_TICKS) / 10_000_000 }
}

fn guid_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn guid_filter(hex: &str) -> Option<String> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..32).step_by(2).map(|i| format!("\\{}", &hex[i..i + 2])).collect())
}

/// `Ann Smith` from `CN=Ann Smith,OU=Staff,DC=lab,DC=test`.
fn first_value(dn: &str) -> String {
    let mut out = String::new();
    let mut chars = dn.chars();
    let mut seen_equals = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            ',' => break,
            '=' if !seen_equals => {
                seen_equals = true;
                out.clear();
            }
            c => out.push(c),
        }
    }
    if seen_equals { out } else { String::new() }
}

/// What every user has. Missing, they could not be read, and the checks
/// that use them would pass when they should not.
///
/// Not badPwdCount: DCs do not replicate it, so a DC has none for a user
/// made on another DC until it counts a wrong password itself. Missing, it
/// is 0. Self-service's own count still stops short of the lockout limit.
const REQUIRED: [&str; 4] = ["userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires", "pwdLastSet"];

fn never(ticks: i64) -> bool {
    ticks <= 0 || ticks == i64::MAX
}

fn user_from(e: SearchEntry) -> LdapResult<Option<User>> {
    let Some(guid) = e.bin_attrs.get("objectGUID").and_then(|v| v.first()).map(|b| guid_hex(b))
        .or_else(|| e.attrs.get("objectGUID").and_then(|v| v.first()).map(|s| guid_hex(s.as_bytes())))
    else {
        return Ok(None);
    };
    if let Some(a) = REQUIRED.iter().find(|a| ldap::attr(&e, a).is_empty()) {
        tracing::warn!("self-service: its account cannot read {a} of {}", e.dn);
        return Err(format!(
            "Self-service's account cannot read {a} of this account, so it cannot check it safely. \
             An admin has to let it read users' account details."
        ));
    }
    let num = |k: &str| ldap::attr(&e, k).parse::<i64>().unwrap_or(0);
    let uac = num("userAccountControl");
    let computed = num("msDS-User-Account-Control-Computed");
    let expiry = num("msDS-UserPasswordExpiryTimeComputed");
    let account_expires = num("accountExpires");
    Ok(Some(User {
        guid,
        name: ldap::attr(&e, "sAMAccountName"),
        display_name: ldap::attr(&e, "displayName"),
        upn: ldap::attr(&e, "userPrincipalName"),
        disabled: uac & 0x2 != 0,
        account_expires: (!never(account_expires)).then(|| ticks_to_unix(account_expires)),
        locked: computed & 0x10 != 0,
        password_expired: computed & 0x80_0000 != 0,
        pwd_last_set: num("pwdLastSet"),
        bad_pwd_count: num("badPwdCount"),
        bad_password_time: ticks_to_unix(num("badPasswordTime")),
        pso: ldap::attr(&e, "msDS-ResultantPSO"),
        expires: (expiry > 0 && expiry != i64::MAX).then(|| ticks_to_unix(expiry)),
        email: ldap::attr(&e, "mail"),
        title: ldap::attr(&e, "title"),
        department: ldap::attr(&e, "department"),
        phone: ldap::attr(&e, "telephoneNumber"),
        mobile: ldap::attr(&e, "mobile"),
        office: ldap::attr(&e, "physicalDeliveryOfficeName"),
        manager: first_value(&ldap::attr(&e, "manager")),
        dn: e.dn,
    }))
}

/// The one user this filter finds; none if it finds none or several.
pub async fn find_user(conn: &mut ldap3::Ldap, base_dn: &str, filter: &str) -> LdapResult<Option<User>> {
    let (found, _) = conn
        .with_timeout(OP_TIMEOUT)
        .search(base_dn, Scope::Subtree, filter, USER_ATTRS.to_vec())
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    if found.len() != 1 {
        return Ok(None);
    }
    match found.into_iter().next() {
        Some(e) => user_from(SearchEntry::construct(e)),
        None => Ok(None),
    }
}

pub async fn user_by_guid(conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> LdapResult<Option<User>> {
    let Some(g) = guid_filter(guid) else { return Ok(None) };
    find_user(conn, base_dn, &format!("(&(objectClass=user)(!(objectClass=computer))(objectGUID={g}))")).await
}

/// The password policy that applies to the user: their PSO's, or the domain's.
/// The password policy that applies to the user. A PSO whose settings cannot
/// be read is an error, never the domain's policy instead: its lockout limit
/// may be lower, and self-service would lock people out.
pub async fn policy(conn: &mut ldap3::Ldap, base_dn: &str, user: &User) -> LdapResult<PasswordPolicy> {
    if user.pso.is_empty() {
        return ldap::get_password_policy(conn, base_dn).await;
    }
    match ldap::read_pso(conn, &user.pso).await? {
        // Every PSO has a precedence of 1 or more; none read means no right to read it.
        Some(pso) if pso.precedence > 0 => Ok(pso.policy),
        _ => Err(UNREADABLE_PSO.into()),
    }
}

pub const UNREADABLE_PSO: &str = "Self-service cannot read the password policy for this account's group, so it does not know its lockout limit. \
     An admin has to use \"Give it these rights\" on EasyDC's Self-service page.";

pub fn lockout(p: &PasswordPolicy) -> super::guard::Lockout {
    super::guard::Lockout { threshold: p.lockout_threshold, window: p.observation_minutes * 60 }
}

/// The domain's own lockout rules: what a name nobody has, or an account
/// that may not use self-service, is counted with, so that it is paused
/// like most real accounts are.
pub async fn domain_rules(conn: &mut ldap3::Ldap, base_dn: &str) -> super::guard::Lockout {
    ldap::get_password_policy(conn, base_dn).await.map(|p| lockout(&p)).unwrap_or(super::guard::Lockout::NONE)
}

/// Whether self-service may act for this user: enabled and not expired, in
/// one of the chosen OUs, not one of the two bind accounts, and not an
/// account only an EasyDC admin may change, unless the settings allow those.
/// Asked at sign-in and again before every change.
pub async fn may_use(conn: &mut ldap3::Ldap, base_dn: &str, d: &Domain, user: &User) -> LdapResult<bool> {
    if !d.settings.enabled
        || user.closed(crate::db::unix_now())
        || !d.settings.covers(&user.dn)
        || user.dn.eq_ignore_ascii_case(&d.settings.bind_dn)
    {
        return Ok(false);
    }
    if settings::own_account(conn, base_dn, &d.server).await?.dn.eq_ignore_ascii_case(&user.dn) {
        return Ok(false);
    }
    // Its password signs every Kerberos ticket: nobody signs in as it.
    if user.name.eq_ignore_ascii_case("krbtgt") {
        return Ok(false);
    }
    Ok(d.settings.admins || !is_admin(conn, base_dn, user).await?)
}

/// The help desk gave this account a new password or unlocked it: whatever
/// wrong ones self-service counted for it are over. The caller made the
/// change already, so a failure here is only logged.
pub async fn forget_wrong_passwords(conn: &mut ldap3::Ldap, server_id: i64, dn: &str) {
    let found = conn.with_timeout(OP_TIMEOUT).search(dn, Scope::Base, "(objectClass=user)", vec!["objectGUID"]).await;
    let entry = found.ok().and_then(|r| r.0.into_iter().next()).map(SearchEntry::construct);
    match entry.as_ref().and_then(|e| e.bin_attrs.get("objectGUID")?.first()) {
        Some(guid) => super::guard::succeeded(&super::guard::account_key(server_id, &guid_hex(guid))),
        None => tracing::warn!("self-service: could not read the objectGUID of {dn}, so its count of wrong passwords stays"),
    }
}

/// Whether only an EasyDC admin may change this account.
pub async fn is_admin(conn: &mut ldap3::Ldap, base_dn: &str, user: &User) -> LdapResult<bool> {
    Ok(Powerful::read(conn, base_dn).await?.reason(conn, &user.dn).await?.is_some())
}

// ── details ──────────────────────────────────────────────────────────────────

/// The details people change themselves: (label, attribute, longest).
pub const DETAILS: [(&str, &str, usize); 3] =
    [("Phone", "telephoneNumber", 64), ("Mobile", "mobile", 64), ("Office", "physicalDeliveryOfficeName", 128)];

/// The changes to make, from what was typed and what the user has now: only
/// what differs, an empty field clearing it. The labels of what changes.
/// The changes to send, and the labels of the fields they change.
pub type DetailChanges = (Vec<Mod<Vec<u8>>>, Vec<&'static str>);

pub fn detail_changes(user: &User, typed: [&str; 3]) -> Result<DetailChanges, String> {
    let now = [&user.phone, &user.mobile, &user.office];
    let mut mods = Vec::new();
    let mut labels = Vec::new();
    for (((label, attr, longest), new), old) in DETAILS.iter().zip(typed).zip(now) {
        let new = new.trim();
        if new.chars().count() > *longest {
            return Err(format!("{label} can be at most {longest} characters."));
        }
        if new.chars().any(char::is_control) {
            return Err(format!("{label} cannot hold line breaks or tabs."));
        }
        if new == old.as_str() {
            continue;
        }
        let name = attr.as_bytes().to_vec();
        mods.push(if new.is_empty() { Mod::Delete(name, HashSet::new()) } else { Mod::Replace(name, HashSet::from([new.as_bytes().to_vec()])) });
        labels.push(*label);
    }
    Ok((mods, labels))
}

pub async fn save_details(conn: &mut ldap3::Ldap, dn: &str, mods: Vec<Mod<Vec<u8>>>) -> LdapResult<()> {
    if mods.is_empty() {
        return Ok(());
    }
    let res = conn.with_timeout(OP_TIMEOUT).modify(dn, mods).await.map_err(ldap::ldap_err)?;
    match res.rc {
        0 => Ok(()),
        50 => Err("Self-service may not change your details: an admin has to give its account that right again. Ask the help desk.".into()),
        _ => Err(ldap::refused("Could not save your details", "your account", &res)),
    }
}

// ── passwords ────────────────────────────────────────────────────────────────

/// What the DC said to a password.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Bind {
    Right,
    Wrong,
    /// Right, but it has expired (`true`) or must be changed now.
    MustChange(bool),
    /// Right, but the account is locked out.
    Locked,
    /// Right, but the account is disabled or has expired.
    Closed,
}

fn data_code(text: &str) -> &str {
    text.split("data ").nth(1).and_then(|s| s.split(',').next()).unwrap_or("").trim()
}

/// Sign in as the user on `url`, on a connection of its own.
pub async fn check_password(limited: &Server, url: &str, dn: &str, password: &str) -> LdapResult<Bind> {
    // An empty password is an anonymous bind, which "succeeds".
    if password.is_empty() {
        return Ok(Bind::Wrong);
    }
    let mut conn = ldap::connect_only(limited, url, None).await?;
    let res = conn.with_timeout(OP_TIMEOUT).simple_bind(dn, password).await.map_err(ldap::ldap_err)?;
    let _ = conn.unbind().await;
    Ok(match (res.rc, data_code(&res.text)) {
        (0, _) => Bind::Right,
        (49, "532") => Bind::MustChange(true),
        (49, "773") => Bind::MustChange(false),
        (49, "775") => Bind::Locked,
        (49, "533") | (49, "701") => Bind::Closed,
        (49, _) => Bind::Wrong,
        (rc, _) => return Err(format!("The DC refused the sign-in (LDAP code {rc}).")),
    })
}

/// What the DC said to a password change.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Done,
    WrongOld,
    /// The new password breaks a rule; in words.
    Rules(String),
    Locked,
    NotAllowed,
    /// Refused for another reason: the DC's words.
    Other(String),
}

fn utf16_quoted(p: &str) -> Vec<u8> {
    format!("\"{p}\"").encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Change the password with the old one, as self-service's account: removing
/// the old value and adding the new in one request is a change, which Samba
/// checks against the old password and the rules, not a reset.
pub async fn change_password(conn: &mut ldap3::Ldap, dn: &str, old: &str, new: &str) -> LdapResult<Change> {
    let res = conn
        .with_timeout(OP_TIMEOUT)
        .modify(
            dn,
            vec![
                Mod::Delete(b"unicodePwd".to_vec(), HashSet::from([utf16_quoted(old)])),
                Mod::Add(b"unicodePwd".to_vec(), HashSet::from([utf16_quoted(new)])),
            ],
        )
        .await
        .map_err(ldap::ldap_err)?;
    Ok(change_result(res.rc, &res.text))
}

fn change_result(rc: u32, text: &str) -> Change {
    match rc {
        0 => Change::Done,
        _ if text.contains("00000056") => Change::WrongOld,
        _ if text.contains("00000775") => Change::Locked,
        _ if text.contains("0000052D") || text.contains("0000052d") => Change::Rules(rule_words(text)),
        50 => Change::NotAllowed,
        _ if text.contains("00000005") => Change::NotAllowed,
        _ => Change::Other(ldap::dc_text(text).to_string()),
    }
}

/// Samba's reason, in the site's words.
fn rule_words(text: &str) -> String {
    let why = text.split("check_password_restrictions: ").nth(1).unwrap_or("").trim();
    let lower = why.to_lowercase();
    if lower.contains("already used") || lower.contains("history") {
        "You have used that password before. Choose one you have not used recently.".into()
    } else if lower.contains("too young") {
        "Your password was changed too recently to change it again yet.".into()
    } else if lower.contains("too short") {
        let n: String = why.split("longer than ").nth(1).unwrap_or("").chars().take_while(char::is_ascii_digit).collect();
        if n.is_empty() { "The new password is too short.".into() } else { format!("The new password is too short: it needs at least {n} characters.") }
    } else if lower.contains("complexity") {
        "The new password is not complex enough: use three of capital letters, small letters, digits and symbols, and not your name.".into()
    } else if why.is_empty() {
        "The new password does not meet the domain's rules.".into()
    } else {
        format!("The new password does not meet the domain's rules: {why}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_read_in_the_three_forms() {
        assert_eq!(parse(" ann "), Some(Typed::Plain("ann".into())));
        assert_eq!(parse("ann@LAB.test"), Some(Typed::At("ann".into(), "lab.test".into())));
        assert_eq!(parse("LAB\\ann"), Some(Typed::Down("LAB".into(), "ann".into())));
        for bad in ["", "  ", "\\ann", "LAB\\", "a\\b\\c", "@lab.test", "ann@", "ann\u{0}"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(parse(&"a".repeat(300)), None);
    }

    fn domain(id: i64, ou: &str) -> Domain {
        Domain {
            server: Server { id, name: format!("D{id}"), ldap_url: String::new(), bind_dn: String::new(), bind_password: String::new(), skip_tls: false },
            settings: Settings { server_id: id, enabled: true, ous: vec![ou.into()], ..Default::default() },
        }
    }

    #[tokio::test]
    async fn a_plain_name_needs_a_domain_when_there_are_several() {
        let one = [domain(1, "OU=Staff,DC=lab,DC=test")];
        assert_eq!(one[0].dns_name(), "lab.test");
        let (found, _) = candidates(&one, &Typed::Plain("a*n)(x".into())).await;
        assert_eq!(found[0].1, r"(&(objectClass=user)(!(objectClass=computer))(sAMAccountName=a\2an\29\28x))");
        let two = [domain(1, "OU=Staff,DC=lab,DC=test"), domain(2, "OU=People,DC=lab26,DC=test")];
        assert!(candidates(&two, &Typed::Plain("ann".into())).await.0.is_empty());
        let (at, _) = candidates(&two, &Typed::At("ann".into(), "lab26.test".into())).await;
        assert_eq!((at.len(), at[0].0.server.id), (1, 2));
        assert!(at[0].1.contains("(sAMAccountName=ann)") && at[0].1.contains("(userPrincipalName=ann@lab26.test)"));
        let (upn, _) = candidates(&two, &Typed::At("ann".into(), "example.com".into())).await;
        assert_eq!(upn.len(), 2, "another suffix is a user principal name, in any domain");
        assert!(!upn[0].1.contains("sAMAccountName"));
    }

    #[test]
    fn only_details_that_differ_are_changed() {
        let user = User { phone: "100".into(), mobile: String::new(), office: "B2".into(), ..Default::default() };
        let (mods, labels) = detail_changes(&user, [" 100 ", "050-1234", ""]).unwrap();
        assert_eq!(labels, ["Mobile", "Office"]);
        assert!(matches!(&mods[0], Mod::Replace(a, v) if a == b"mobile" && v.contains(&b"050-1234".to_vec())));
        assert!(matches!(&mods[1], Mod::Delete(a, v) if a == b"physicalDeliveryOfficeName" && v.is_empty()));
        assert!(detail_changes(&user, ["100", "", "B2"]).unwrap().0.is_empty());
        assert!(detail_changes(&user, [&"1".repeat(65), "", ""]).unwrap_err().contains("at most 64"));
        assert!(detail_changes(&user, ["1\n2", "", ""]).unwrap_err().contains("line breaks"));
        assert_eq!(first_value("CN=Ann Smith,OU=Staff,DC=lab,DC=test"), "Ann Smith");
        assert_eq!(first_value(r"CN=Smith\, Ann,OU=Staff,DC=lab,DC=test"), "Smith, Ann");
        assert_eq!(first_value(""), "");
    }

    fn entry(attrs: &[(&str, &str)]) -> SearchEntry {
        let mut e = SearchEntry {
            dn: "CN=Ann,OU=Staff,DC=lab,DC=test".into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect(),
            bin_attrs: Default::default(),
        };
        e.bin_attrs.insert("objectGUID".into(), vec![vec![1; 16]]);
        e
    }

    #[test]
    fn an_account_is_read_only_if_its_checks_can_be() {
        let all = [
            ("userAccountControl", "512"),
            ("msDS-User-Account-Control-Computed", "0"),
            ("accountExpires", "9223372036854775807"),
            ("pwdLastSet", "134422541390013810"),
            ("badPwdCount", "0"),
        ];
        let u = user_from(entry(&all)).unwrap().unwrap();
        assert!(!u.closed(2_000_000_000) && u.account_expires.is_none());
        for missing in REQUIRED {
            let some: Vec<_> = all.iter().copied().filter(|(k, _)| *k != missing).collect();
            assert!(user_from(entry(&some)).unwrap_err().contains(missing), "{missing}");
        }
        // Not replicated: a user made on another DC has none here.
        let uncounted: Vec<_> = all.iter().copied().filter(|(k, _)| *k != "badPwdCount").collect();
        assert_eq!(user_from(entry(&uncounted)).unwrap().unwrap().bad_pwd_count, 0);
        let mut gone = all;
        gone[0] = ("userAccountControl", "514");
        assert!(user_from(entry(&gone)).unwrap().unwrap().closed(0), "disabled");
        gone = all;
        gone[2] = ("accountExpires", "134422541390013810");
        let expired = user_from(entry(&gone)).unwrap().unwrap();
        assert_eq!(expired.account_expires, Some(1_797_780_539));
        assert!(expired.closed(1_797_780_539) && !expired.closed(1_797_780_538));
        gone[2] = ("accountExpires", "0");
        assert!(!user_from(entry(&gone)).unwrap().unwrap().closed(i64::MAX - 1));
    }

    #[test]
    fn guids_and_times_are_read() {
        assert_eq!(guid_hex(&[0, 1, 0xab]), "0001ab");
        assert_eq!(guid_filter("000102030405060708090a0b0c0d0e0f").unwrap(), r"\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f");
        assert_eq!(guid_filter("*)(cn=*"), None);
        assert_eq!(ticks_to_unix(0), 0);
        assert_eq!(ticks_to_unix(134_422_541_390_013_810), 1_797_780_539);
    }

    #[test]
    fn the_dcs_answers_to_a_change_are_put_in_words() {
        let r = |t: &str| change_result(19, t);
        assert_eq!(change_result(0, ""), Change::Done);
        assert_eq!(r("00000056: Constraint violation - check_password_restrictions: The old password specified doesn't match!"), Change::WrongOld);
        assert_eq!(r("00000775: Account locked out"), Change::Locked);
        assert_eq!(
            r("0000052D: Constraint violation - check_password_restrictions: the password is too short. It should be equal or longer than 8 characters!"),
            Change::Rules("The new password is too short: it needs at least 8 characters.".into())
        );
        assert!(matches!(r("0000052D: Constraint violation - check_password_restrictions: the password was already used (in history)!"), Change::Rules(t) if t.contains("used that password before")));
        assert!(matches!(r("0000052D: Constraint violation - check_password_restrictions: password is too young to change!"), Change::Rules(t) if t.contains("too recently")));
        assert_eq!(change_result(50, "Insufficient access"), Change::NotAllowed);
        assert_eq!(data_code("80090308: LdapErr: DSID-0C09030B, comment: AcceptSecurityContext error, data 532, v893"), "532");
        assert_eq!(utf16_quoted("a"), vec![b'"', 0, b'a', 0, b'"', 0]);
    }
}
