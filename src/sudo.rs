//! sudo rules kept in the directory, for SSSD.
//!
//! sudo's own schema (`sudoRole`, from `docs/schema.ActiveDirectory` in sudo's
//! source) is added once, on the schema master, in two files. SSSD reads the
//! rules as the client's computer account and caches them. What was found on a
//! Samba 4.19 lab with an Ubuntu 24.04 client, and what EasyDC does about it:
//!
//! - sudo's schema gives `sudoRole` no default permissions, so a rule only has
//!   what it inherits, and no computer may read it. `OU=SUDOers`, where EasyDC
//!   keeps rules, lets Authenticated Users read everything in it, and a rule
//!   computers cannot read is marked.
//! - sudo compares `sudoHost` with the server's own short name unless its
//!   `fqdn` option is set, so a computer is written by both names.
//! - SSSD's smart refresh sees edits within 15 minutes but not deletions, which
//!   last until the full refresh, up to 6 hours. So a rule can be turned off
//!   first, by taking its users away, and deleted later.
//! - Samba takes only Active Directory's form of a time,
//!   `20261210000000.0Z`, not the `20261210000000Z` sudo's own docs use. sudo
//!   enforces the dates itself.

use ldap3::{Mod, Scope, SearchEntry};
use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::{
    health::{attr_ci, attrs_ci, civil_from_days, days_from_civil, read_one, search},
    ldap::{self, dn_escape, ldap_err, ldap_escape, LdapResult, OP_TIMEOUT},
    sd::{Descriptor, Entry, CONTAINER_INHERIT, INHERIT_ONLY},
};

pub const CLASS: &str = "sudoRole";
/// sudo's attributes. `sudoRunAs` is the old form of `sudoRunAsUser`.
pub const ATTRIBUTES: [&str; 10] = [
    "sudoUser",
    "sudoHost",
    "sudoCommand",
    "sudoRunAs",
    "sudoOption",
    "sudoRunAsUser",
    "sudoRunAsGroup",
    "sudoNotBefore",
    "sudoNotAfter",
    "sudoOrder",
];
/// The name of the entry whose options sudo applies to every rule on every
/// server. It is not a rule: it names no one, by design.
pub const DEFAULTS: &str = "defaults";
/// The OU EasyDC keeps rules in, under the domain, as sudo's docs name it.
pub const OU: &str = "SUDOers";
/// sudoRole's schemaIDGUID, dff80949-6769-4f67-ae91-b761dfe80ddf, as stored.
const SUDO_ROLE: [u8; 16] = [0x49, 0x09, 0xf8, 0xdf, 0x69, 0x67, 0x67, 0x4f, 0xae, 0x91, 0xb7, 0x61, 0xdf, 0xe8, 0x0d, 0xdf];
/// Read property, list contents, list object and read control: what
/// Authenticated Users may do to users and groups.
const READ: u32 = 0x0002_0094;
const READ_PROPERTY: u32 = 0x10;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
/// S-1-5-11, Authenticated Users.
const AUTHENTICATED_USERS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
/// A group this many direct members or more is "big" for the warnings.
pub const BIG_GROUP: usize = 50;
const MAX_NAME: usize = 64;
const MAX_VALUE: usize = 1024;
const MAX_VALUES: usize = 200;
/// SSSD's full refresh, by default: how long a deleted rule can last.
pub const FULL_REFRESH_HOURS: i64 = 6;

/// The schema comes in two files, applied one after the other, each in a run
/// of its own: the class names the attributes, which Samba only finds once
/// they are in the schema.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Part {
    Attributes,
    Class,
}

impl Part {
    /// By the name the page links to.
    pub fn from_file(name: &str) -> Option<Part> {
        match name {
            "attributes.ldif" => Some(Part::Attributes),
            "class.ldif" => Some(Part::Class),
            _ => None,
        }
    }

    pub fn file_name(self) -> &'static str {
        match self {
            Part::Attributes => "easydc-sudo-1-attributes.ldif",
            Part::Class => "easydc-sudo-2-class.ldif",
        }
    }
}

/// One of the schema files, with the schema's own DN put in.
pub fn schema_ldif(part: Part, schema_dn: &str) -> String {
    let file = match part {
        Part::Attributes => include_str!("sudo-attributes.ldif"),
        Part::Class => include_str!("sudo-class.ldif"),
    };
    file.replace("${SCHEMADN}", schema_dn)
}

/// What of sudo's schema the domain has.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Schema {
    /// How many of the ten attributes.
    pub attributes: usize,
    pub class: bool,
}

impl Schema {
    pub fn ready(self) -> bool {
        self.attributes == ATTRIBUTES.len() && self.class
    }
}

pub async fn schema(conn: &mut ldap3::Ldap, schema_dn: &str) -> LdapResult<Schema> {
    let names: String = ATTRIBUTES.iter().chain([&CLASS]).map(|n| format!("(lDAPDisplayName={n})")).collect();
    let found = search(conn, schema_dn, Scope::OneLevel, &format!("(|{names})"), vec!["lDAPDisplayName", "objectClass"]).await?;
    let is = |e: &SearchEntry, class: &str| attrs_ci(e, "objectClass").iter().any(|c| c.eq_ignore_ascii_case(class));
    Ok(Schema {
        attributes: found.iter().filter(|e| is(e, "attributeSchema")).count(),
        class: found.iter().any(|e| is(e, "classSchema") && attr_ci(e, "lDAPDisplayName").eq_ignore_ascii_case(CLASS)),
    })
}

pub fn ou_dn(base_dn: &str) -> String {
    format!("OU={OU},{base_dn}")
}

// ── who may read ─────────────────────────────────────────────────────────────

/// Whether an entry lets the domain's computers read the object it is on (or,
/// with `below`, the rules under it): Authenticated Users, Everyone or Domain
/// Computers, reading every property. Deny entries are not weighed.
fn lets_computers_read(e: &Entry, domain_computers: Option<&[u8]>, below: bool) -> bool {
    let who = e.sid.as_slice() == AUTHENTICATED_USERS
        || e.sid.as_slice() == [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        || domain_computers.is_some_and(|d| e.sid.as_slice() == d);
    let reads = e.mask & (READ_PROPERTY | GENERIC_READ | GENERIC_ALL) != 0;
    let applies = e.applies_to.is_none() || e.applies_to == Some(SUDO_ROLE);
    let place = if below { e.flags & CONTAINER_INHERIT != 0 } else { e.flags & INHERIT_ONLY == 0 };
    !e.deny && who && reads && e.object.is_none() && applies && place
}

/// Domain Computers' SID, from the domain's: `<domain SID>-515`.
pub fn domain_computers(domain_sid: &[u8]) -> Option<Vec<u8>> {
    let count = *domain_sid.get(1)?;
    if domain_sid.len() != 8 + 4 * usize::from(count) {
        return None;
    }
    let mut sid = domain_sid.to_vec();
    sid[1] = count + 1;
    sid.extend(515u32.to_le_bytes());
    Some(sid)
}

fn bytes_of(e: &SearchEntry, key: &str) -> Option<Vec<u8>> {
    e.bin_attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, v)| v.first().cloned())
        .or_else(|| e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.first()).map(|s| s.as_bytes().to_vec()))
}

// ── rules ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    /// No users: it grants nothing, and can be deleted once clients have seen that.
    TurnedOff,
    /// Not a rule: sudo's own `cn=defaults`, options for every server.
    Defaults,
    Ended,
    NotYet,
}

/// One rule, as the page shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub dn: String,
    pub name: String,
    pub description: String,
    pub users: Vec<String>,
    pub hosts: Vec<String>,
    pub commands: Vec<String>,
    /// `sudoRunAsUser`, or the old `sudoRunAs` when that is not there.
    pub run_as_users: Vec<String>,
    pub run_as_groups: Vec<String>,
    /// Every option but `!authenticate`, which `no_password` says.
    pub options: Vec<String>,
    pub no_password: bool,
    pub order: Option<i64>,
    /// As `2026-12-10 00:00 UTC`.
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// As an `<input type="datetime-local">` takes it.
    pub not_before_input: String,
    pub not_after_input: String,
    pub state: State,
    /// Where it is, when not in `OU=SUDOers`.
    pub elsewhere: Option<String>,
    /// Whether the domain's computers may read it; None when its access list
    /// could not be read.
    pub readable: Option<bool>,
    /// When it was last changed, for a rule turned off: whether clients have
    /// had time to see it.
    pub changed_unix: i64,
}

impl Rule {
    /// Whether it is the entry with sudo's options for every server.
    pub fn is_defaults(&self) -> bool {
        self.name.eq_ignore_ascii_case(DEFAULTS)
    }
}

/// `20261210000000.0Z`, `20261210000000Z` and the like, as seconds since 1970, UTC.
pub fn parse_time(text: &str) -> Option<i64> {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() < 12 {
        return None;
    }
    let n = |a: usize, b: usize| digits.get(a..b).and_then(|s| s.parse::<i64>().ok());
    let (y, mo, d, h, mi) = (n(0, 4)?, n(4, 6)?, n(6, 8)?, n(8, 10)?, n(10, 12)?);
    let s = n(12, 14).unwrap_or(0);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s)
}

fn civil(unix: i64) -> (i64, i64, i64, i64, i64) {
    let (y, m, d) = civil_from_days(unix.div_euclid(86_400));
    let rest = unix.rem_euclid(86_400);
    (y, m, d, rest / 3600, rest % 3600 / 60)
}

/// As the page shows a time.
pub fn show_time(unix: i64) -> String {
    let (y, m, d, h, mi) = civil(unix);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02} UTC")
}

/// As Samba stores it: Active Directory's generalized time, with the fraction.
pub fn ad_time(unix: i64) -> String {
    let (y, m, d, h, mi) = civil(unix);
    format!("{y:04}{m:02}{d:02}{h:02}{mi:02}00.0Z")
}

fn input_time(unix: i64) -> String {
    let (y, m, d, h, mi) = civil(unix);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}")
}

/// A time from an `<input type="datetime-local">`, `2026-12-10T00:00`, taken as UTC.
pub fn parse_input_time(text: &str) -> Option<i64> {
    let digits: String = text.trim().chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 12 && digits.len() != 14 {
        return None;
    }
    parse_time(&digits)
}

fn read_rule(e: &SearchEntry, base_dn: &str, domain_computers: Option<&[u8]>, now: i64) -> Rule {
    let all = |k: &str| attrs_ci(e, k);
    let mut options = all("sudoOption");
    let no_password = options.iter().any(|o| o == "!authenticate");
    options.retain(|o| o != "!authenticate");
    let mut run_as_users = all("sudoRunAsUser");
    // sudo reads the old form only without the new one. Both together, saved
    // as the new one, would let people run commands as more users.
    if run_as_users.is_empty() {
        run_as_users = all("sudoRunAs");
    }
    let before = parse_time(&attr_ci(e, "sudoNotBefore"));
    let after = parse_time(&attr_ci(e, "sudoNotAfter"));
    let users = all("sudoUser");
    let name = attr_ci(e, "cn");
    let state = if users.is_empty() && name.eq_ignore_ascii_case(DEFAULTS) {
        State::Defaults
    } else if users.is_empty() {
        State::TurnedOff
    } else if after.is_some_and(|t| t <= now) {
        State::Ended
    } else if before.is_some_and(|t| t > now) {
        State::NotYet
    } else {
        State::Active
    };
    let parent = ldap::dn_parts(&e.dn).get(1..).map(|p| p.join(",")).unwrap_or_default();
    let readable = bytes_of(e, "nTSecurityDescriptor")
        .and_then(|raw| Descriptor::parse(&raw).ok())
        .map(|d| d.entries().iter().any(|x| lets_computers_read(x, domain_computers, false)));
    Rule {
        dn: e.dn.clone(),
        name,
        description: attr_ci(e, "description"),
        users,
        hosts: all("sudoHost"),
        commands: all("sudoCommand"),
        run_as_users,
        run_as_groups: all("sudoRunAsGroup"),
        options,
        no_password,
        order: attr_ci(e, "sudoOrder").parse().ok(),
        not_before: before.map(show_time),
        not_after: after.map(show_time),
        not_before_input: before.map(input_time).unwrap_or_default(),
        not_after_input: after.map(input_time).unwrap_or_default(),
        state,
        elsewhere: (!parent.eq_ignore_ascii_case(&ou_dn(base_dn))).then_some(parent),
        readable,
        changed_unix: parse_time(&attr_ci(e, "whenChanged")).unwrap_or(0),
    }
}

fn rule_attrs() -> Vec<&'static str> {
    let mut a = vec!["cn", "description", "whenChanged", "nTSecurityDescriptor"];
    a.extend(ATTRIBUTES);
    a
}

/// The domain's SID, as bytes.
async fn domain_sid(conn: &mut ldap3::Ldap, base_dn: &str) -> Option<Vec<u8>> {
    let e = read_one(conn, base_dn, vec!["objectSid"]).await.ok()?;
    bytes_of(&e, "objectSid")
}

/// Every rule in the domain, wherever it is, since SSSD searches the whole
/// domain. In order, as sudo weighs them, then by name.
pub async fn list(conn: &mut ldap3::Ldap, base_dn: &str, now: i64) -> LdapResult<Vec<Rule>> {
    let computers = domain_sid(conn, base_dn).await.and_then(|s| domain_computers(&s));
    let (entries, _) = conn
        .with_controls(ldap::sd_flags_dacl())
        .with_timeout(OP_TIMEOUT)
        .search(base_dn, Scope::Subtree, "(objectClass=sudoRole)", rule_attrs())
        .await
        .map_err(ldap_err)?
        .success()
        .map_err(ldap_err)?;
    let mut rules: Vec<Rule> = entries
        .into_iter()
        .map(SearchEntry::construct)
        .map(|e| read_rule(&e, base_dn, computers.as_deref(), now))
        .collect();
    rules.sort_by(|a, b| {
        a.order.unwrap_or(i64::MAX).cmp(&b.order.unwrap_or(i64::MAX)).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(rules)
}

/// One rule, by its DN, only if it is a sudo rule in this domain.
pub async fn find(conn: &mut ldap3::Ldap, base_dn: &str, dn: &str, now: i64) -> LdapResult<Rule> {
    let in_domain = dn.len() > base_dn.len() && dn.to_lowercase().ends_with(&format!(",{}", base_dn.to_lowercase()));
    if !in_domain {
        return Err("That is not a sudo rule in this domain.".to_string());
    }
    let computers = domain_sid(conn, base_dn).await.and_then(|s| domain_computers(&s));
    let found = conn
        .with_controls(ldap::sd_flags_dacl())
        .with_timeout(OP_TIMEOUT)
        .search(dn, Scope::Base, "(objectClass=sudoRole)", rule_attrs())
        .await
        .map_err(ldap_err)?
        .success();
    match found {
        Ok((entries, _)) => entries
            .into_iter()
            .next()
            .map(|e| read_rule(&SearchEntry::construct(e), base_dn, computers.as_deref(), now))
            .ok_or_else(|| "That sudo rule no longer exists. Reload the page to see the current list.".to_string()),
        Err(_) => Err("That sudo rule no longer exists. Reload the page to see the current list.".to_string()),
    }
}

// ── OU=SUDOers ───────────────────────────────────────────────────────────────

/// Whether OU=SUDOers is there, and lets computers read what is in it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Place {
    pub exists: bool,
    pub readable: bool,
}

async fn read_dacl(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<Option<Descriptor>> {
    let found = conn
        .with_controls(ldap::sd_flags_dacl())
        .with_timeout(OP_TIMEOUT)
        .search(dn, Scope::Base, "(objectClass=*)", vec!["nTSecurityDescriptor"])
        .await
        .map_err(ldap_err)?
        .success();
    let Ok((entries, _)) = found else { return Ok(None) };
    let Some(e) = entries.into_iter().next().map(SearchEntry::construct) else { return Ok(None) };
    let raw = bytes_of(&e, "nTSecurityDescriptor")
        .ok_or_else(|| format!("The DC did not give the access list of {dn}; the account EasyDC signs in with may not be allowed to read it."))?;
    Descriptor::parse(&raw).map(Some).map_err(|why| format!("Could not read the access list of {dn}: {why}"))
}

pub async fn place(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<Place> {
    let computers = domain_sid(conn, base_dn).await.and_then(|s| domain_computers(&s));
    Ok(match read_dacl(conn, &ou_dn(base_dn)).await? {
        None => Place { exists: false, readable: false },
        Some(d) => Place {
            exists: true,
            readable: d.entries().iter().any(|e| !e.inherited && lets_computers_read(e, computers.as_deref(), true)),
        },
    })
}

/// Let Authenticated Users read OU=SUDOers and everything in it, as they may
/// read users and groups. Returns whether the entry was added.
pub async fn grant_read(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<bool> {
    let dn = ou_dn(base_dn);
    let mut d = read_dacl(conn, &dn).await?.ok_or_else(|| format!("There is no {dn}."))?;
    if !d.add(&Entry::allow(READ, CONTAINER_INHERIT, None, None, &AUTHENTICATED_USERS)) {
        return Ok(false);
    }
    let res = conn
        .with_controls(ldap::sd_flags_dacl())
        .with_timeout(OP_TIMEOUT)
        .modify(&dn, vec![Mod::Replace(b"nTSecurityDescriptor".to_vec(), HashSet::from([d.to_bytes()]))])
        .await
        .map_err(ldap_err)?;
    if res.rc != 0 {
        return Err(ldap::refused("Could not let computers read the sudo rules", &dn, &res));
    }
    Ok(true)
}

/// Make OU=SUDOers if it is not there, with the read access computers need.
/// Returns whether it was made.
pub async fn ensure_place(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<bool> {
    let dn = ou_dn(base_dn);
    if place(conn, base_dn).await?.exists {
        return Ok(false);
    }
    let entry = vec![
        ("objectClass", HashSet::from(["top", "organizationalUnit"])),
        ("ou", HashSet::from([OU])),
        ("description", HashSet::from(["sudo rules, read by SSSD on Linux servers. Made by EasyDC."])),
    ];
    let res = conn.with_timeout(OP_TIMEOUT).add(&dn, entry).await.map_err(ldap_err)?;
    if res.rc != 0 && res.rc != 68 {
        return Err(ldap::refused("Could not make the OU for sudo rules", &dn, &res));
    }
    grant_read(conn, base_dn).await?;
    Ok(res.rc == 0)
}

// ── what an admin types ──────────────────────────────────────────────────────

/// A rule as the form sends it, one value a line.
#[derive(Debug, Clone, Default)]
pub struct Input {
    pub name: String,
    pub description: String,
    pub users: String,
    pub hosts: String,
    pub commands: String,
    pub run_as_users: String,
    pub run_as_groups: String,
    pub options: String,
    pub no_password: bool,
    pub order: String,
    pub not_before: String,
    pub not_after: String,
}

/// A rule checked and tidied, ready to write.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Checked {
    pub name: String,
    pub description: String,
    pub users: Vec<String>,
    pub hosts: Vec<String>,
    pub commands: Vec<String>,
    pub run_as_users: Vec<String>,
    pub run_as_groups: Vec<String>,
    /// With `!authenticate` when there is no password.
    pub options: Vec<String>,
    pub order: Option<i64>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
}

fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

fn plain(value: &str, what: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("{what} \"{}\" has a control character in it.", value.escape_debug()));
    }
    if value.len() > MAX_VALUE {
        return Err(format!("{what} is longer than {MAX_VALUE} characters."));
    }
    Ok(())
}

/// `had`: how many the rule had before, which it may keep.
fn too_many(values: &[String], had: usize, what: &str) -> Result<(), String> {
    if values.len() > MAX_VALUES.max(had) {
        return Err(format!("A rule can have at most {MAX_VALUES} {what}."));
    }
    Ok(())
}

/// A user or group name, as SSSD gives it: lower case, since Active Directory
/// names are not case-sensitive and SSSD lowers them.
fn name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.starts_with(['!', '#', '+', '%', ' ']) && !name.contains([',', '\\', '"', ':'])
}

/// `ALL`, a user, or `%group`.
fn user_value(value: &str) -> Result<String, String> {
    plain(value, "The user")?;
    if value.eq_ignore_ascii_case("ALL") {
        return Ok("ALL".to_string());
    }
    if let Some(group) = value.strip_prefix('%') {
        let group = group.trim();
        if name_ok(group) {
            return Ok(format!("%{}", group.to_lowercase()));
        }
    } else if name_ok(value) {
        return Ok(value.to_lowercase());
    }
    Err(format!("\"{value}\" is not a user name, a group as %name, or ALL."))
}

fn host_ok(host: &str) -> bool {
    let name = host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !label.starts_with('-')
    });
    host.len() <= 253 && (name || is_address(host))
}

/// `ALL`, a host name, or an address or network.
fn host_value(value: &str) -> Result<String, String> {
    plain(value, "The host")?;
    if value.eq_ignore_ascii_case("ALL") {
        return Ok("ALL".to_string());
    }
    let host = value.to_lowercase();
    if host_ok(&host) {
        return Ok(host);
    }
    Err(format!("\"{value}\" is not a host name, an address, or ALL."))
}

/// `ALL`, a full path with or without arguments, `sudoedit` and a path, each
/// of them perhaps after `!`.
fn command_value(value: &str) -> Result<String, String> {
    plain(value, "The command")?;
    let (not, rest) = match value.strip_prefix('!') {
        Some(rest) => ("!", rest.trim_start()),
        None => ("", value),
    };
    if rest.eq_ignore_ascii_case("ALL") {
        return Ok(format!("{not}ALL"));
    }
    let program = rest.split_whitespace().next().unwrap_or("");
    let path = if program == "sudoedit" { rest.split_whitespace().nth(1).unwrap_or("") } else { program };
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(format!(
            "\"{value}\" does not start with a full path, such as /usr/bin/systemctl. sudo only runs a command named by its full path, so that a program of the same name elsewhere cannot be run instead."
        ));
    }
    Ok(format!("{not}{rest}"))
}

/// `ALL`, a user, `%group` or `#uid` to run as.
fn run_as_user_value(value: &str) -> Result<String, String> {
    if let Some(uid) = value.strip_prefix('#')
        && !uid.is_empty()
        && uid.chars().all(|c| c.is_ascii_digit())
    {
        return Ok(value.to_string());
    }
    user_value(value).map_err(|_| format!("\"{value}\" is not a user to run as: a name, %group, #uid, or ALL."))
}

fn run_as_group_value(value: &str) -> Result<String, String> {
    plain(value, "The group")?;
    if value.eq_ignore_ascii_case("ALL") {
        return Ok("ALL".to_string());
    }
    if name_ok(value) {
        return Ok(value.to_lowercase());
    }
    Err(format!("\"{value}\" is not a group to run as: a name or ALL."))
}

/// A sudoers option: `name`, `!name`, `name=value`, `name+=value`, `name-=value`.
fn option_value(value: &str) -> Result<String, String> {
    plain(value, "The option")?;
    let name: String = value.trim_start_matches('!').chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let after = &value.trim_start_matches('!')[name.len()..];
    let ok = !name.is_empty()
        && (after.is_empty() || after.starts_with('=') || after.starts_with("+=") || after.starts_with("-="))
        && !(value.starts_with('!') && !after.is_empty());
    if ok {
        return Ok(value.to_string());
    }
    Err(format!("\"{value}\" is not a sudo option, such as !authenticate or env_keep+=\"HOME\"."))
}

/// A new rule's name, which becomes its CN.
pub fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the rule a name.".to_string());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("A rule's name can be at most {MAX_NAME} characters."));
    }
    if name.eq_ignore_ascii_case(DEFAULTS) {
        return Err("sudo applies the options of an entry named \"defaults\" to every rule on every server. Give the rule another name.".to_string());
    }
    if !name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) {
        return Err("A rule's name can have letters, digits, spaces, dots, dashes and underscores.".to_string());
    }
    Ok(name.to_string())
}

/// [`check_edit`] for a new rule.
#[cfg(test)]
pub fn check(input: &Input) -> Result<Checked, String> {
    check_edit(input, None)
}

/// Check what was typed, and tidy it. A rule needs at least one user, one host
/// and one command; without users it is a rule turned off.
///
/// When the rule is edited, `before` is what it was: a value it already had
/// may stay, even in a form EasyDC does not take for a new one. sudo knows
/// more forms, such as `#uid`, `+netgroup` and `web*`, and a rule made with
/// another tool may use them.
pub fn check_edit(input: &Input, before: Option<&Rule>) -> Result<Checked, String> {
    let had = |of: fn(&Rule) -> &Vec<String>| before.map(of).map_or(&[][..], Vec::as_slice);
    let each = |text: &str, f: fn(&str) -> Result<String, String>, had: &[String], what: &str| -> Result<Vec<String>, String> {
        let keep = |v: &String| f(v).or_else(|why| had.iter().find(|h| h.trim() == v).cloned().ok_or(why));
        let values: Vec<String> = lines(text).iter().map(keep).collect::<Result<_, _>>()?;
        too_many(&values, had.len(), what)?;
        let mut seen = HashSet::new();
        Ok(values.into_iter().filter(|v| seen.insert(v.clone())).collect())
    };
    let name = check_name(&input.name)?;
    let description = input.description.trim().to_string();
    plain(&description, "The description")?;
    let users = each(&input.users, user_value, had(|r| &r.users), "users and groups")?;
    let hosts = each(&input.hosts, host_value, had(|r| &r.hosts), "hosts")?;
    let commands = each(&input.commands, command_value, had(|r| &r.commands), "commands")?;
    if users.is_empty() {
        return Err("Name at least one user or group the rule is for, or ALL.".to_string());
    }
    if hosts.is_empty() {
        return Err("Name at least one host the rule is for, or ALL.".to_string());
    }
    if commands.is_empty() {
        return Err("Name at least one command, or ALL.".to_string());
    }
    let mut options = each(&input.options, option_value, had(|r| &r.options), "options")?;
    // The checkbox says whether there is `!authenticate`. `authenticate` is
    // an option of its own: it has this rule ask for a password when sudo's
    // defaults say not to, so it goes only when the box is ticked.
    options.retain(|o| o != "!authenticate" && !(input.no_password && o == "authenticate"));
    if input.no_password {
        options.insert(0, "!authenticate".to_string());
    }
    let order = match input.order.trim() {
        "" => None,
        n => Some(n.parse::<i64>().ok().filter(|n| (0..=1_000_000).contains(n) || before.is_some_and(|b| b.order == Some(*n))).ok_or("The order is a whole number from 0 to 1000000.")?),
    };
    let time = |text: &str, what: &str| -> Result<Option<i64>, String> {
        match text.trim() {
            "" => Ok(None),
            t => parse_input_time(t).map(Some).ok_or_else(|| format!("The {what} time is not a date and time.")),
        }
    };
    let not_before = time(&input.not_before, "start")?;
    let not_after = time(&input.not_after, "end")?;
    if let (Some(b), Some(a)) = (not_before, not_after)
        && a <= b
    {
        return Err("The rule ends before it starts.".to_string());
    }
    Ok(Checked {
        name,
        description,
        users,
        hosts,
        commands,
        run_as_users: each(&input.run_as_users, run_as_user_value, had(|r| &r.run_as_users), "users to run as")?,
        run_as_groups: each(&input.run_as_groups, run_as_group_value, had(|r| &r.run_as_groups), "groups to run as")?,
        options,
        order,
        not_before,
        not_after,
    })
}

// ── what the directory says about it ─────────────────────────────────────────

/// A computer found for a host name: its short name and its DNS name.
async fn computer(conn: &mut ldap3::Ldap, base_dn: &str, host: &str) -> LdapResult<Option<Vec<String>>> {
    let short = host.split('.').next().unwrap_or(host);
    let filter = format!(
        "(&(objectClass=computer)(|(sAMAccountName={}$)(dNSHostName={})))",
        ldap_escape(short),
        ldap_escape(host)
    );
    let found = search(conn, base_dn, Scope::Subtree, &filter, vec!["sAMAccountName", "dNSHostName"]).await?;
    let matching = found.iter().find(|e| {
        let dns = attr_ci(e, "dNSHostName").to_lowercase();
        let sam = attr_ci(e, "sAMAccountName").to_lowercase();
        dns == host || (!host.contains('.') && sam.trim_end_matches('$') == host)
    });
    Ok(matching.map(|e| {
        let mut names = vec![attr_ci(e, "sAMAccountName").trim_end_matches('$').to_lowercase()];
        let dns = attr_ci(e, "dNSHostName").to_lowercase();
        if !dns.is_empty() && dns != names[0] {
            names.push(dns);
        }
        names
    }))
}

/// An address, or a network as `10.0.0.0/8` or `10.0.0.0/255.0.0.0`. Not told
/// by its characters: `db1.fab.ad` has only those of an IPv6 address.
fn is_address(host: &str) -> bool {
    let (addr, mask) = host.split_once('/').map_or((host, None), |(a, m)| (a, Some(m)));
    match (addr.parse::<IpAddr>(), mask) {
        (Err(_), _) => false,
        (Ok(_), None) => true,
        (Ok(IpAddr::V4(_)), Some(m)) => m.parse::<u8>().is_ok_and(|b| b <= 32) || m.parse::<Ipv4Addr>().is_ok(),
        (Ok(IpAddr::V6(_)), Some(m)) => m.parse::<u8>().is_ok_and(|b| b <= 128),
    }
}

/// A host sudo matches in a way EasyDC does not follow: an address, a
/// network, a netgroup or a pattern such as `web*`.
fn is_odd_host(host: &str) -> bool {
    let h = host.trim_start_matches('!').trim();
    h.starts_with('+') || h.contains(['*', '?', '[']) || is_address(h)
}

/// A user or group sudo matches in a way EasyDC does not follow: by its
/// number, `#uid` or `%#gid`, or in a netgroup.
fn is_odd_user(user: &str) -> bool {
    user.trim_start_matches('!').trim().starts_with(['#', '+']) || is_odd_group(user)
}

/// The same for a value that can be about a group's members.
fn is_odd_group(user: &str) -> bool {
    let u = user.trim_start_matches('!').trim();
    ["+", "%#", "%:#"].iter().any(|p| u.starts_with(p))
}

/// Each host that is a computer in the domain, by both its names, since sudo
/// compares the server's short name unless `fqdn` is set. Returns the hosts to
/// write and those that are not computers here.
pub async fn resolve_hosts(conn: &mut ldap3::Ldap, base_dn: &str, hosts: &[String]) -> LdapResult<(Vec<String>, Vec<String>)> {
    let mut out: Vec<String> = Vec::new();
    let mut unknown = Vec::new();
    for host in hosts {
        // Written as it is: one left out with `!`, or not a computer's name.
        if host == "ALL" || host.starts_with('!') || is_odd_host(host) {
            out.push(host.clone());
            continue;
        }
        match computer(conn, base_dn, host).await? {
            Some(names) => out.extend(names),
            None => {
                unknown.push(host.clone());
                out.push(host.clone());
            }
        }
    }
    let mut seen = HashSet::new();
    out.retain(|h| seen.insert(h.clone()));
    Ok((out, unknown))
}

/// A rule as one user, group or computer sees it, and why it reaches them.
#[derive(Debug, Clone, Serialize)]
pub struct Reach {
    pub name: String,
    pub via: String,
    pub hosts: Vec<String>,
    pub commands: Vec<String>,
    pub run_as: Vec<String>,
    pub no_password: bool,
    pub state: State,
    pub readable: Option<bool>,
}

fn reach(rule: &Rule, via: String) -> Reach {
    Reach {
        name: rule.name.clone(),
        via,
        hosts: rule.hosts.clone(),
        commands: rule.commands.clone(),
        run_as: rule.run_as_users.clone(),
        no_password: rule.no_password,
        state: rule.state,
        readable: rule.readable,
    }
}

/// A `sudoUser` or `sudoHost` value as SSSD compares it: whether it is left
/// out with `!`, and the name in lower case, without a `DOMAIN\\` in front or
/// an `@realm` behind. `%:group` is a group, as `%group` is.
pub fn normal(value: &str) -> (bool, String) {
    let (negated, v) = match value.trim().strip_prefix('!') {
        Some(v) => (true, v.trim()),
        None => (false, value.trim()),
    };
    if v == "ALL" {
        return (negated, "ALL".to_string());
    }
    let (group, name) = match v.strip_prefix("%:").or_else(|| v.strip_prefix('%')) {
        Some(g) => (true, g),
        None => (false, v),
    };
    let name = name.rsplit('\\').next().unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name).to_lowercase();
    (negated, if group { format!("%{name}") } else { name })
}

/// Why a rule reaches a user, from its `sudoUser` values: None when it does
/// not, or when it leaves them out with `!`. `groups` are the user's groups,
/// nested ones and the primary group included, in lower case.
pub fn user_via(users: &[String], user: &str, groups: &[String]) -> Option<String> {
    let user = user.to_lowercase();
    let (mut direct, mut all, mut through) = (false, false, Vec::new());
    for value in users {
        let (negated, n) = normal(value);
        let hit = n == "ALL" || n == user || n.strip_prefix('%').is_some_and(|g| groups.iter().any(|x| x == g));
        if negated && hit {
            return None;
        }
        if negated {
            continue;
        }
        if n == "ALL" {
            all = true;
        } else if n == user {
            direct = true;
        } else if hit {
            through.push(n);
        }
    }
    if direct {
        Some("Names them".to_string())
    } else if !through.is_empty() {
        Some(format!("Through {}", through.join(", ")))
    } else if all {
        Some("Everyone (ALL)".to_string())
    } else {
        None
    }
}

/// Why a rule reaches a group's members: it names the group, or a group it is
/// in. `parents` are those groups, in lower case. A rule for ALL is left out:
/// it is not about the group.
pub fn group_via(users: &[String], group: &str, parents: &[String]) -> Option<String> {
    let group = group.to_lowercase();
    let (mut direct, mut through) = (false, Vec::new());
    for value in users {
        let (negated, n) = normal(value);
        let Some(g) = n.strip_prefix('%') else { continue };
        let hit = g == group || parents.iter().any(|p| p == g);
        if negated && hit {
            return None;
        }
        if negated || !hit {
            continue;
        }
        if g == group {
            direct = true;
        } else {
            through.push(n.clone());
        }
    }
    if direct {
        Some("Names this group".to_string())
    } else if !through.is_empty() {
        Some(format!("Through {}, which this group is in", through.join(", ")))
    } else {
        None
    }
}

/// Why a rule applies on a computer, from its `sudoHost` values. `names` are
/// the computer's short and DNS names, in lower case. Addresses and
/// netgroups are not matched: say so where they are.
pub fn host_via(hosts: &[String], names: &[String]) -> Option<String> {
    let (mut direct, mut all) = (false, false);
    for value in hosts {
        let (negated, n) = normal(value);
        let hit = n == "ALL" || names.contains(&n);
        if negated && hit {
            return None;
        }
        if negated {
            continue;
        }
        if n == "ALL" {
            all = true;
        } else if hit {
            direct = true;
        }
    }
    if direct {
        Some("Names this computer".to_string())
    } else if all {
        Some("Every host (ALL)".to_string())
    } else {
        None
    }
}

/// How many rules have a value EasyDC does not follow, and are not known to
/// reach whoever is asked about: they may.
fn may_reach(rules: &[Rule], odd: impl Fn(&Rule) -> bool, reaches: impl Fn(&Rule) -> bool) -> usize {
    rules.iter().filter(|r| odd(r) && !reaches(r)).count()
}

/// The rules that reach someone, something, and what EasyDC could not follow.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Reaching {
    pub rules: Vec<Reach>,
    /// For a user: whether the account is disabled, which SSSD sees late.
    pub disabled: bool,
    /// Rules that may reach it too, by a value EasyDC does not follow: for a
    /// computer an address, network, netgroup or pattern; for a user or a
    /// group a number or netgroup.
    pub not_matched: usize,
}

/// The groups a member is in, at any depth, by `sAMAccountName` in lower case.
async fn groups_of(conn: &mut ldap3::Ldap, base_dn: &str, dn: &str) -> LdapResult<Vec<String>> {
    let filter = format!("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={}))", ldap_escape(dn));
    let found = search(conn, base_dn, Scope::Subtree, &filter, vec!["sAMAccountName"]).await?;
    Ok(found.iter().map(|e| attr_ci(e, "sAMAccountName").to_lowercase()).collect())
}

pub async fn reaching_user(conn: &mut ldap3::Ldap, base_dn: &str, username: &str, now: i64) -> LdapResult<Reaching> {
    let filter = format!("(&(objectClass=user)(!(objectClass=computer))(sAMAccountName={}))", ldap_escape(username));
    let found = search(conn, base_dn, Scope::Subtree, &filter, vec!["sAMAccountName", "primaryGroupID", "userAccountControl"]).await?;
    let user = found.first().ok_or_else(|| format!("There is no user named {username}."))?;
    let mut groups = groups_of(conn, base_dn, &user.dn).await?;
    // The primary group, Domain Users for most, is not in `member`, but SSSD
    // counts it, and the groups it is in.
    let base = read_one(conn, base_dn, vec!["objectSid"]).await?;
    if let Some(domain) = ldap::object_sid(&base) {
        let sid = format!("{domain}-{}", attr_ci(user, "primaryGroupID"));
        let primary = search(conn, base_dn, Scope::Subtree, &format!("(&(objectClass=group)(objectSid={sid}))"), vec!["sAMAccountName"]).await?;
        if let Some(p) = primary.first() {
            groups.push(attr_ci(p, "sAMAccountName").to_lowercase());
            groups.extend(groups_of(conn, base_dn, &p.dn).await?);
        }
    }
    let name = attr_ci(user, "sAMAccountName");
    let rules = list(conn, base_dn, now).await?;
    Ok(Reaching {
        rules: rules.iter().filter_map(|r| user_via(&r.users, &name, &groups).map(|v| reach(r, v))).collect(),
        disabled: attr_ci(user, "userAccountControl").parse::<u32>().is_ok_and(|u| u & 2 != 0),
        not_matched: may_reach(&rules, |r| r.users.iter().any(|u| is_odd_user(u)), |r| user_via(&r.users, &name, &groups).is_some()),
    })
}

pub async fn reaching_group(conn: &mut ldap3::Ldap, base_dn: &str, group: &str, now: i64) -> LdapResult<Reaching> {
    let filter = format!("(&(objectClass=group)(sAMAccountName={}))", ldap_escape(group));
    let found = search(conn, base_dn, Scope::Subtree, &filter, vec!["sAMAccountName"]).await?;
    let g = found.first().ok_or_else(|| format!("There is no group named {group}."))?;
    let parents = groups_of(conn, base_dn, &g.dn).await?;
    let name = attr_ci(g, "sAMAccountName");
    let rules = list(conn, base_dn, now).await?;
    Ok(Reaching {
        rules: rules.iter().filter_map(|r| group_via(&r.users, &name, &parents).map(|v| reach(r, v))).collect(),
        disabled: false,
        not_matched: may_reach(&rules, |r| r.users.iter().any(|u| is_odd_group(u)), |r| group_via(&r.users, &name, &parents).is_some()),
    })
}

pub async fn reaching_computer(conn: &mut ldap3::Ldap, base_dn: &str, computer_name: &str, now: i64) -> LdapResult<Reaching> {
    let wanted = computer_name.trim_end_matches('$').to_lowercase();
    let names = computer(conn, base_dn, &wanted).await?.ok_or_else(|| format!("There is no computer named {computer_name}."))?;
    let rules = list(conn, base_dn, now).await?;
    let matched: Vec<Reach> = rules.iter().filter_map(|r| host_via(&r.hosts, &names).map(|v| reach(r, v))).collect();
    let not_matched = may_reach(&rules, |r| r.hosts.iter().any(|h| is_odd_host(h)), |r| host_via(&r.hosts, &names).is_some());
    Ok(Reaching { rules: matched, disabled: false, not_matched })
}

/// What the directory knows of a user or group a rule names.
#[derive(Debug, Clone, PartialEq)]
pub struct Named {
    pub value: String,
    pub found: bool,
    /// For a group: Domain Users, Domain Computers, or this many members or more.
    pub big: bool,
    /// For a user: the account is disabled.
    pub disabled: bool,
}

/// The users and groups that rules name, each once, as [`look_up`] takes them:
/// those left out with `!` too. A rule that has ended names no one who
/// matters, and an ID or a netgroup is not a name the directory can answer for.
pub fn names_in(rules: &[Rule]) -> Vec<String> {
    let mut names: Vec<String> = rules
        .iter()
        .filter(|r| r.state != State::Ended)
        .flat_map(|r| r.users.iter().map(|u| normal(u).1))
        .filter(|n| n != "ALL" && !n.is_empty() && !n.starts_with(['#', '+']) && !n.starts_with("%#"))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The users and groups of one rule that the directory can answer for, as
/// [`look_up`] takes them, before saving it. Those left out with `!`, by
/// number or in a netgroup are not asked about.
pub fn names_of(users: &[String]) -> Vec<String> {
    users.iter().filter(|u| !is_odd_user(u)).map(|u| normal(u)).filter(|(negated, n)| !negated && !n.is_empty()).map(|(_, n)| n).collect()
}

pub async fn look_up(conn: &mut ldap3::Ldap, base_dn: &str, values: &[String]) -> LdapResult<Vec<Named>> {
    let mut out = Vec::new();
    for value in values {
        if value == "ALL" {
            out.push(Named { value: value.clone(), found: true, big: true, disabled: false });
            continue;
        }
        let (name, group) = match value.strip_prefix('%') {
            Some(g) => (g, true),
            None => (value.as_str(), false),
        };
        let filter = if group {
            format!("(&(objectClass=group)(sAMAccountName={}))", ldap_escape(name))
        } else {
            format!("(&(objectClass=user)(!(objectClass=computer))(sAMAccountName={}))", ldap_escape(name))
        };
        let found = search(conn, base_dn, Scope::Subtree, &filter, vec!["objectSid", "member", "userAccountControl"]).await?;
        let big = found.first().is_some_and(|e| {
            let rid = ldap::object_sid(e).and_then(|s| s.rsplit('-').next().map(str::to_string)).unwrap_or_default();
            group && (rid == "513" || rid == "515" || attrs_ci(e, "member").len() >= BIG_GROUP)
        });
        let disabled = !group && found.first().is_some_and(|e| attr_ci(e, "userAccountControl").parse::<i64>().is_ok_and(|u| u & 2 != 0));
        out.push(Named { value: value.clone(), found: !found.is_empty(), big, disabled });
    }
    Ok(out)
}

/// What to make sure the admin means before saving.
pub fn warnings(rule: &Checked, named: &[Named], unknown_hosts: &[String]) -> Vec<String> {
    let mut w = Vec::new();
    let all_commands = rule.commands.iter().any(|c| c == "ALL");
    if rule.options.iter().any(|o| o == "!authenticate") {
        w.push("No password is asked. If one of these accounts is taken over, so is root on these servers, without the attacker knowing the password.".to_string());
    }
    let big: Vec<&str> = named.iter().filter(|n| n.big).map(|n| n.value.as_str()).collect();
    if all_commands && !big.is_empty() {
        w.push(format!(
            "Every command is allowed for {}, which is a great many accounts. That makes each of them root.",
            big.join(", ")
        ));
    }
    if all_commands && rule.hosts.iter().any(|h| h == "ALL") {
        w.push("Every command on every server: these accounts are root on every Linux server that reads sudo rules from the directory.".to_string());
    }
    if rule.commands.iter().any(|c| c.starts_with('!')) {
        w.push("A command left out with ! is easy to get around: whoever may run other commands as root, such as a shell, an editor or a copy of the program under another name, can run it anyway.".to_string());
    }
    for n in named.iter().filter(|n| !n.found) {
        let what = if n.value.starts_with('%') { "group" } else { "user" };
        w.push(format!(
            "There is no {what} named {} in the directory. The rule does nothing for that name, unless it is an account local to the servers.",
            n.value.trim_start_matches('%')
        ));
    }
    if !unknown_hosts.is_empty() {
        w.push(format!(
            "{} {} not a computer in the domain. sudo compares a host with the server's own name, so check it is spelled as the server calls itself.",
            unknown_hosts.join(", "),
            if unknown_hosts.len() == 1 { "is" } else { "are" }
        ));
    }
    w
}

// ── writing ──────────────────────────────────────────────────────────────────

fn values(v: &[String]) -> HashSet<&str> {
    v.iter().map(String::as_str).collect()
}

fn time_value(t: Option<i64>) -> Vec<String> {
    t.map(ad_time).into_iter().collect()
}

/// A new rule, in OU=SUDOers, made first if it is not there.
pub async fn add(conn: &mut ldap3::Ldap, base_dn: &str, rule: &Checked) -> LdapResult<String> {
    ensure_place(conn, base_dn).await?;
    let dn = format!("CN={},{}", dn_escape(&rule.name), ou_dn(base_dn));
    let order = rule.order.map(|o| o.to_string()).into_iter().collect::<Vec<_>>();
    let (before, after) = (time_value(rule.not_before), time_value(rule.not_after));
    let mut entry: Vec<(&str, HashSet<&str>)> = vec![
        ("objectClass", HashSet::from(["top", CLASS])),
        ("cn", HashSet::from([rule.name.as_str()])),
        ("sudoUser", values(&rule.users)),
        ("sudoHost", values(&rule.hosts)),
        ("sudoCommand", values(&rule.commands)),
        ("sudoRunAsUser", values(&rule.run_as_users)),
        ("sudoRunAsGroup", values(&rule.run_as_groups)),
        ("sudoOption", values(&rule.options)),
        ("sudoOrder", values(&order)),
        ("sudoNotBefore", values(&before)),
        ("sudoNotAfter", values(&after)),
    ];
    if !rule.description.is_empty() {
        entry.push(("description", HashSet::from([rule.description.as_str()])));
    }
    entry.retain(|(_, v)| !v.is_empty());
    let res = conn.with_timeout(OP_TIMEOUT).add(&dn, entry).await.map_err(ldap_err)?;
    match res.rc {
        0 => Ok(dn),
        68 => Err(format!("There is already a sudo rule called {}.", rule.name)),
        _ => Err(ldap::refused("Could not add the sudo rule", &rule.name, &res)),
    }
}

/// Write every field of a rule that exists. Its name stays.
pub async fn update(conn: &mut ldap3::Ldap, dn: &str, rule: &Checked) -> LdapResult<()> {
    let order = rule.order.map(|o| o.to_string()).into_iter().collect::<Vec<_>>();
    let (before, after) = (time_value(rule.not_before), time_value(rule.not_after));
    let description: Vec<String> = (!rule.description.is_empty()).then(|| rule.description.clone()).into_iter().collect();
    let set = |attr: &str, v: &[String]| Mod::Replace(attr.as_bytes().to_vec(), v.iter().map(|s| s.as_bytes().to_vec()).collect::<HashSet<_>>());
    let mods = vec![
        set("sudoUser", &rule.users),
        set("sudoHost", &rule.hosts),
        set("sudoCommand", &rule.commands),
        set("sudoRunAsUser", &rule.run_as_users),
        set("sudoRunAs", &[]),
        set("sudoRunAsGroup", &rule.run_as_groups),
        set("sudoOption", &rule.options),
        set("sudoOrder", &order),
        set("sudoNotBefore", &before),
        set("sudoNotAfter", &after),
        set("description", &description),
    ];
    let res = conn.with_timeout(OP_TIMEOUT).modify(dn, mods).await.map_err(ldap_err)?;
    match res.rc {
        0 => Ok(()),
        _ => Err(ldap::refused("Could not save the sudo rule", dn, &res)),
    }
}

/// Take every user off a rule, so it grants nothing. Clients see that within
/// SSSD's smart refresh, unlike a deletion.
pub async fn turn_off(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<()> {
    let res = conn
        .with_timeout(OP_TIMEOUT)
        .modify(dn, vec![Mod::Replace(b"sudoUser".to_vec(), HashSet::new())])
        .await
        .map_err(ldap_err)?;
    match res.rc {
        0 => Ok(()),
        _ => Err(ldap::refused("Could not turn the sudo rule off", dn, &res)),
    }
}

pub async fn delete(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<()> {
    let res = conn.with_timeout(OP_TIMEOUT).delete(dn).await.map_err(ldap_err)?;
    match res.rc {
        0 => Ok(()),
        _ => Err(ldap::refused("Could not delete the sudo rule", dn, &res)),
    }
}

/// What changed, for the audit log: `users: a, b → a, c; hosts: …`.
pub fn changes(before: &Rule, after: &Checked) -> String {
    let mut options = before.options.clone();
    if before.no_password {
        options.insert(0, "!authenticate".to_string());
    }
    let mut run_as = before.run_as_users.clone();
    run_as.sort();
    let show = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
    let mut out = Vec::new();
    for (what, was, now) in [
        ("users", before.users.clone(), after.users.clone()),
        ("hosts", before.hosts.clone(), after.hosts.clone()),
        ("commands", before.commands.clone(), after.commands.clone()),
        ("run as", run_as, { let mut v = after.run_as_users.clone(); v.sort(); v }),
        ("run as groups", before.run_as_groups.clone(), after.run_as_groups.clone()),
        ("options", options, after.options.clone()),
    ] {
        let (mut a, mut b) = (was.clone(), now.clone());
        a.sort();
        b.sort();
        if a != b {
            out.push(format!("{what}: {} → {}", show(&was), show(&now)));
        }
    }
    let order = |o: Option<i64>| o.map(|o| o.to_string()).unwrap_or_else(|| "none".to_string());
    if before.order != after.order {
        out.push(format!("order: {} → {}", order(before.order), order(after.order)));
    }
    let when = |t: Option<i64>| t.map(show_time).unwrap_or_else(|| "none".to_string());
    let was_before = before.not_before.clone().unwrap_or_else(|| "none".to_string());
    let was_after = before.not_after.clone().unwrap_or_else(|| "none".to_string());
    if was_before != when(after.not_before) {
        out.push(format!("valid from: {was_before} → {}", when(after.not_before)));
    }
    if was_after != when(after.not_after) {
        out.push(format!("valid until: {was_after} → {}", when(after.not_after)));
    }
    if before.description != after.description {
        out.push("description changed".to_string());
    }
    if out.is_empty() { "nothing changed".to_string() } else { out.join("; ") }
}

/// For the audit log: who, where and what.
pub fn summary(rule: &Checked) -> String {
    format!(
        "{} (users: {}; hosts: {}; commands: {}{})",
        rule.name,
        rule.users.join(", "),
        rule.hosts.join(", "),
        rule.commands.join(", "),
        if rule.options.iter().any(|o| o == "!authenticate") { "; no password" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = "CN=Schema,CN=Configuration,DC=lab,DC=test";

    fn input(users: &str, hosts: &str, commands: &str) -> Input {
        Input { name: "web admins".into(), users: users.into(), hosts: hosts.into(), commands: commands.into(), ..Default::default() }
    }

    #[test]
    fn the_schema_comes_as_two_files_naming_the_domains_schema() {
        let attributes = schema_ldif(Part::Attributes, SCHEMA);
        let class = schema_ldif(Part::Class, SCHEMA);
        for ldif in [&attributes, &class] {
            assert!(!ldif.contains("${") && !ldif.contains("DC=X"), "every place filled");
            assert!(!ldif.contains("distinguishedName:") && !ldif.contains("instanceType:"), "Samba sets these itself");
        }
        assert_eq!(attributes.matches("\ndn: ").count() + usize::from(attributes.starts_with("dn: ")), 10);
        for a in ATTRIBUTES {
            assert!(attributes.contains(&format!("dn: CN={a},{SCHEMA}")), "{a}");
            assert!(class.contains(&format!("mayContain: {a}\n")), "{a}");
        }
        assert_eq!(class.matches("dn: ").count(), 1);
        assert!(class.contains(&format!("dn: CN=sudoRole,{SCHEMA}")));
        assert!(class.contains("schemaIDGUID:: SQn432lnZ0+ukbdh3+gN3w=="), "the GUID the code looks for");
        assert!(!class.contains("mustContain"));
        assert!(Part::Attributes.file_name() < Part::Class.file_name(), "they sort in the order to apply them");
        assert_eq!(Part::from_file("class.ldif"), Some(Part::Class));
        assert_eq!(Part::from_file("../x"), None);
    }

    #[test]
    fn times_are_read_in_every_form_and_written_as_samba_takes_them() {
        let t = parse_time("20261210000000.0Z").unwrap();
        assert_eq!(parse_time("20261210000000Z"), Some(t), "sudo's own form");
        assert_eq!(parse_time("202612100000Z"), Some(t), "without seconds");
        assert_eq!(ad_time(t), "20261210000000.0Z");
        assert_eq!(show_time(t), "2026-12-10 00:00 UTC");
        assert_eq!(parse_input_time("2026-12-10T00:00"), Some(t));
        assert_eq!(input_time(t + 3600 * 13 + 60 * 5), "2026-12-10T13:05");
        assert_eq!(parse_time("20261310000000Z"), None);
        assert_eq!(parse_time("nonsense"), None);
        assert_eq!(parse_input_time("2026-12-10"), None);
    }

    #[test]
    fn what_is_typed_is_tidied() {
        let mut i = input(" Yariv \n%Web-Admins\nall\nyariv\n", "ALL", "/usr/bin/systemctl restart nginx\n!/usr/bin/su\nsudoedit /etc/hosts");
        i.options = "env_keep+=\"HOME\"\n!authenticate".into();
        i.order = " 10 ".into();
        i.not_after = "2027-01-01T00:00".into();
        let c = check(&i).unwrap();
        assert_eq!(c.users, ["yariv", "%web-admins", "ALL"], "lower case, as SSSD names them, once each");
        assert_eq!(c.hosts, ["ALL"]);
        assert_eq!(c.commands, ["/usr/bin/systemctl restart nginx", "!/usr/bin/su", "sudoedit /etc/hosts"]);
        let paths = check(&input("ann", "ALL", "/opt/Tool\n/opt/tool\n/opt/tool")).unwrap();
        assert_eq!(paths.commands, ["/opt/Tool", "/opt/tool"], "paths are case-sensitive");
        assert_eq!(c.options, ["env_keep+=\"HOME\""], "!authenticate is the checkbox's to say");
        assert_eq!(c.order, Some(10));
        assert_eq!(c.not_after.map(ad_time).as_deref(), Some("20270101000000.0Z"));
        i.no_password = true;
        assert_eq!(check(&i).unwrap().options, ["!authenticate", "env_keep+=\"HOME\""]);
    }

    #[test]
    fn what_is_not_a_rule_is_refused_in_words() {
        assert!(check(&input("", "ALL", "ALL")).unwrap_err().contains("at least one user"));
        assert!(check(&input("ann", "", "ALL")).unwrap_err().contains("host"));
        assert!(check(&input("ann", "ALL", "")).unwrap_err().contains("command"));
        assert!(check(&input("ann", "ALL", "systemctl restart nginx")).unwrap_err().contains("full path"));
        assert!(check(&input("ann", "ALL", "/usr/bin/")).is_err());
        assert!(check(&input("ann", "ALL", "sudoedit hosts")).is_err());
        assert!(check(&input("!ann", "ALL", "ALL")).is_err(), "no negated users");
        assert!(check(&input("%", "ALL", "ALL")).is_err());
        assert!(check(&input("ann", "web server", "ALL")).is_err());
        assert!(check(&input("ann", "ALL", "/bin/true\u{7}")).unwrap_err().contains("control character"));
        let mut i = input("ann", "ALL", "ALL");
        i.name = "a,b".into();
        assert!(check(&i).unwrap_err().contains("letters"));
        i.name = "x".repeat(65);
        assert!(check(&i).is_err());
        let mut i = input("ann", "ALL", "ALL");
        i.options = "bad option".into();
        assert!(check(&i).unwrap_err().contains("not a sudo option"));
        i.options = "!env_keep=x".into();
        assert!(check(&i).is_err());
        let mut i = input("ann", "ALL", "ALL");
        i.not_before = "2027-01-02T00:00".into();
        i.not_after = "2027-01-01T00:00".into();
        assert!(check(&i).unwrap_err().contains("ends before it starts"));
        i.order = "-1".into();
        assert!(check(&i).is_err());
    }

    #[test]
    fn hosts_and_run_as_take_their_own_forms() {
        let c = check(&input("ann", "Web1.Lab.Test\n10.0.0.0/24\nfe80::1", "ALL")).unwrap();
        assert_eq!(c.hosts, ["web1.lab.test", "10.0.0.0/24", "fe80::1"]);
        let mut i = input("ann", "ALL", "ALL");
        i.run_as_users = "postgres\n#1001\n%dba".into();
        i.run_as_groups = "Docker".into();
        let c = check(&i).unwrap();
        assert_eq!((c.run_as_users, c.run_as_groups), (vec!["postgres".to_string(), "#1001".into(), "%dba".into()], vec!["docker".to_string()]));
        assert!(is_address("10.0.0.0/24") && is_address("fe80::1") && !is_address("web1") && !is_address("beef"));
        assert!(is_address("10.0.0.0/255.0.0.0") && is_address("fd00::/8") && !is_address("10.0.0.0/33") && !is_address("10.0.0.0/"));
        for name in ["db1.fab.ad", "cafe.de", "a.b"] {
            assert!(!is_address(name), "{name} is a host's name, not an address");
            assert_eq!(check(&input("ann", name, "ALL")).unwrap().hosts, [name]);
        }
        assert!(check(&input("ann", "10.0.0.0/33", "ALL")).is_err());
    }

    #[test]
    fn a_password_asked_for_on_purpose_stays_asked_for() {
        let mut i = input("ann", "ALL", "ALL");
        i.options = "authenticate\nuse_pty".into();
        assert_eq!(check(&i).unwrap().options, ["authenticate", "use_pty"], "it overrides !authenticate in sudo's defaults");
        i.no_password = true;
        assert_eq!(check(&i).unwrap().options, ["!authenticate", "use_pty"], "the box says the opposite");
    }

    #[test]
    fn a_rule_keeps_what_another_tool_wrote_in_it() {
        let mut before = rule(&["#10001", "%#100", "+admins", "!bob", "LAB\\ann"]);
        before.hosts = v(&["web*", "+webservers", "!web9"]);
        before.commands = v(&["sha224:0GomF8mNN3wlDt1HD9XldjJ3SNgpFdbjO1+NsQ== /bin/ls"]);
        before.order = Some(2_000_000);
        let mut i = input(&before.users.join("\n"), &before.hosts.join("\r\n"), &before.commands[0]);
        i.order = "2000000".into();
        i.description = "now with a description".into();
        assert!(check(&i).is_err(), "not for a new rule");
        let kept = check_edit(&i, Some(&before)).unwrap();
        assert_eq!((&kept.users, &kept.hosts, &kept.commands, kept.order), (&before.users, &before.hosts, &before.commands, before.order));
        assert_eq!(changes(&before, &kept), "description changed");
        assert_eq!(names_of(&kept.users), ["ann"], "only a name is looked up");
        i.hosts = "db*".into();
        assert!(check_edit(&i, Some(&before)).unwrap_err().contains("db*"), "a new value is checked");
    }

    #[test]
    fn rules_easydc_cannot_match_are_counted_and_not_left_out() {
        let of = |users: &[&str]| Rule { users: v(users), ..rule(&[]) };
        let rules = [of(&["#10001"]), of(&["%#100"]), of(&["+admins"]), of(&["bob"]), of(&["ann", "#7"])];
        let ann = |r: &Rule| user_via(&r.users, "ann", &[]).is_some();
        assert_eq!(may_reach(&rules, |r| r.users.iter().any(|u| is_odd_user(u)), ann), 3);
        assert_eq!(may_reach(&rules, |r| r.users.iter().any(|u| is_odd_group(u)), |_| false), 2, "#uid is not about a group");
        for h in ["10.0.0.0/8", "+webservers", "web*", "web[12]", "db?", "!10.0.0.1"] {
            assert!(is_odd_host(h), "{h}");
        }
        assert!(!is_odd_host("web2") && !is_odd_host("ALL") && !is_odd_host("db1.fab.ad"));
    }

    #[test]
    fn sudos_defaults_are_not_a_rule_turned_off() {
        let entry = |attrs: &[(&str, &[&str])]| SearchEntry {
            dn: "CN=defaults,OU=SUDOers,DC=lab,DC=test".into(),
            attrs: attrs.iter().map(|(k, x)| (k.to_string(), v(x))).collect(),
            bin_attrs: Default::default(),
        };
        let r = read_rule(&entry(&[("cn", &["Defaults"]), ("sudoOption", &["use_pty"])]), "DC=lab,DC=test", None, 0);
        assert!(r.state == State::Defaults && r.is_defaults());
        let mut i = input("ann", "ALL", "ALL");
        i.name = "Defaults".into();
        assert!(check(&i).unwrap_err().contains("every rule on every server"));
        // The old sudoRunAs counts only without the new one, as in sudo.
        let both = read_rule(&entry(&[("cn", &["web"]), ("sudoRunAsUser", &["www-data"]), ("sudoRunAs", &["ALL"])]), "DC=lab,DC=test", None, 0);
        assert_eq!(both.run_as_users, ["www-data"]);
    }

    fn named(value: &str, found: bool, big: bool) -> Named {
        Named { value: value.into(), found, big, disabled: false }
    }

    #[test]
    fn risky_rules_are_named_before_saving() {
        let mut i = input("%domain users", "ALL", "ALL\n!/usr/bin/su");
        i.no_password = true;
        let c = check(&i).unwrap();
        let w = warnings(&c, &[named("%domain users", true, true)], &[]);
        assert_eq!(w.len(), 4, "{w:#?}");
        assert!(w[0].contains("No password"));
        assert!(w[1].contains("%domain users"));
        assert!(w[2].contains("every Linux server"));
        assert!(w[3].contains("easy to get around"));

        let c = check(&input("ann\n%ghosts", "web9", "/usr/bin/id")).unwrap();
        let w = warnings(&c, &[named("ann", true, false), named("%ghosts", false, false)], &["web9".to_string()]);
        assert_eq!(w.len(), 2, "{w:#?}");
        assert!(w[0].contains("no group named ghosts"));
        assert!(w[1].contains("web9 is not a computer"));

        let c = check(&input("ann", "web1", "/usr/bin/id")).unwrap();
        assert!(warnings(&c, &[named("ann", true, false)], &[]).is_empty());
    }

    const AU: [u8; 12] = AUTHENTICATED_USERS;

    #[test]
    fn computers_read_a_rule_only_when_an_entry_lets_them() {
        let domain: Vec<u8> = vec![1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
        let dc = domain_computers(&domain).unwrap();
        assert_eq!(ldap::sid_string(&dc).as_deref(), Some("S-1-5-21-1-2-3-515"));
        let inherited = |e: Entry| Entry { inherited: true, flags: CONTAINER_INHERIT, ..e };
        // What OU=SUDOers gives, as seen on a rule in it.
        assert!(lets_computers_read(&inherited(Entry::allow(READ, 0, None, None, &AU)), Some(&dc), false));
        assert!(lets_computers_read(&Entry::allow(READ_PROPERTY, 0, None, None, &dc), Some(&dc), false));
        assert!(lets_computers_read(&Entry::allow(GENERIC_READ, 0, None, Some(SUDO_ROLE), &AU), None, false));
        // What LAB's rules had: list contents for Pre-Windows 2000, read for users and groups only.
        let pre2000 = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x2a, 2, 0, 0];
        assert!(!lets_computers_read(&Entry::allow(0x4, 0, None, None, &pre2000), Some(&dc), false));
        let user_class = [0xba, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2];
        assert!(!lets_computers_read(&Entry::allow(READ, 0, None, Some(user_class), &AU), None, false));
        assert!(!lets_computers_read(&Entry::allow(0x4, 0, None, None, &AU), None, false), "list only");
        assert!(!lets_computers_read(&Entry::allow(READ, INHERIT_ONLY | CONTAINER_INHERIT, None, None, &AU), None, false), "only for what is below");
        assert!(!lets_computers_read(&Entry { deny: true, ..Entry::allow(READ, 0, None, None, &AU) }, None, false));
        // On the OU: only an entry passed down counts.
        assert!(lets_computers_read(&Entry::allow(READ, CONTAINER_INHERIT, None, None, &AU), None, true));
        assert!(!lets_computers_read(&Entry::allow(READ, 0, None, None, &AU), None, true), "the OU's own read, which LAB's had");
    }

    fn rule(users: &[&str]) -> Rule {
        Rule {
            dn: "CN=web,OU=SUDOers,DC=lab,DC=test".into(),
            name: "web".into(),
            description: String::new(),
            users: users.iter().map(|s| s.to_string()).collect(),
            hosts: vec!["ALL".into()],
            commands: vec!["/usr/bin/id".into()],
            run_as_users: vec![],
            run_as_groups: vec![],
            options: vec![],
            no_password: false,
            order: None,
            not_before: None,
            not_after: None,
            not_before_input: String::new(),
            not_after_input: String::new(),
            state: State::Active,
            elsewhere: None,
            readable: Some(true),
            changed_unix: 0,
        }
    }

    #[test]
    fn the_audit_log_says_what_changed() {
        let before = rule(&["ann", "%ops"]);
        let mut i = input("ann\n%dba", "ALL", "/usr/bin/id");
        i.name = "web".into();
        i.no_password = true;
        let after = check(&i).unwrap();
        assert_eq!(changes(&before, &after), "users: ann, %ops → ann, %dba; options: none → !authenticate");
        let same = check(&input("%ops\nann", "ALL", "/usr/bin/id")).unwrap();
        assert_eq!(changes(&before, &same), "nothing changed", "the order of values does not matter");
        assert_eq!(summary(&after), "web (users: ann, %dba; hosts: ALL; commands: /usr/bin/id; no password)");
    }

    #[test]
    fn a_rule_says_whether_it_is_in_force() {
        let base = "DC=lab,DC=test";
        let now = parse_time("20261211120000Z").unwrap();
        let entry = |attrs: &[(&str, &[&str])], dn: &str| SearchEntry {
            dn: dn.into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect())).collect(),
            bin_attrs: Default::default(),
        };
        let r = read_rule(
            &entry(&[("cn", &["web"]), ("sudoUser", &["ann"]), ("sudoOption", &["!authenticate", "env_reset"]), ("sudoRunAs", &["postgres"])], "CN=web,OU=SUDOers,DC=lab,DC=test"),
            base,
            None,
            now,
        );
        assert_eq!((r.state, r.no_password, r.options.clone(), r.run_as_users.clone(), r.elsewhere.clone(), r.readable), (State::Active, true, vec!["env_reset".to_string()], vec!["postgres".to_string()], None, None));
        let off = read_rule(&entry(&[("cn", &["x"])], "CN=x,OU=Linux,DC=lab,DC=test"), base, None, now);
        assert_eq!((off.state, off.elsewhere.as_deref()), (State::TurnedOff, Some("OU=Linux,DC=lab,DC=test")));
        let ended = read_rule(&entry(&[("sudoUser", &["ann"]), ("sudoNotAfter", &["20261210000000.0Z"])], "CN=x,OU=SUDOers,DC=lab,DC=test"), base, None, now);
        assert_eq!((ended.state, ended.not_after.as_deref(), ended.not_after_input.as_str()), (State::Ended, Some("2026-12-10 00:00 UTC"), "2026-12-10T00:00"));
        let later = read_rule(&entry(&[("sudoUser", &["ann"]), ("sudoNotBefore", &["20270101000000Z"])], "CN=x,OU=SUDOers,DC=lab,DC=test"), base, None, now);
        assert_eq!(later.state, State::NotYet);
    }

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_user_is_reached_directly_through_groups_or_by_all() {
        let groups = v(&["linux admins", "domain users"]);
        assert_eq!(user_via(&v(&["alice"]), "Alice", &groups).as_deref(), Some("Names them"));
        assert_eq!(user_via(&v(&["%Linux Admins"]), "alice", &groups).as_deref(), Some("Through %linux admins"));
        assert_eq!(user_via(&v(&["ALL"]), "alice", &groups).as_deref(), Some("Everyone (ALL)"));
        assert_eq!(user_via(&v(&["bob", "%web"]), "alice", &groups), None);
        // The forms sudo takes besides EasyDC's own.
        assert_eq!(user_via(&v(&["LAB\\alice"]), "alice", &groups).as_deref(), Some("Names them"));
        assert_eq!(user_via(&v(&["alice@lab.test"]), "alice", &groups).as_deref(), Some("Names them"));
        assert_eq!(user_via(&v(&["%:Domain Users"]), "alice", &groups).as_deref(), Some("Through %domain users"));
        // Left out with !, whatever else names them.
        assert_eq!(user_via(&v(&["%linux admins", "!alice"]), "alice", &groups), None);
        assert_eq!(user_via(&v(&["ALL", "!%domain users"]), "alice", &groups), None);
        assert_eq!(user_via(&v(&["ALL", "!bob"]), "alice", &groups).as_deref(), Some("Everyone (ALL)"));
        // A turned-off rule names no one.
        assert_eq!(user_via(&[], "alice", &groups), None);
    }

    #[test]
    fn a_group_is_reached_by_name_or_through_a_group_it_is_in() {
        let parents = v(&["all admins"]);
        assert_eq!(group_via(&v(&["%Linux Admins"]), "linux admins", &parents).as_deref(), Some("Names this group"));
        assert_eq!(group_via(&v(&["%all admins"]), "linux admins", &parents).as_deref(), Some("Through %all admins, which this group is in"));
        assert_eq!(group_via(&v(&["ALL", "alice"]), "linux admins", &parents), None, "ALL and users are not about the group");
        assert_eq!(group_via(&v(&["%all admins", "!%linux admins"]), "linux admins", &parents), None);
    }

    #[test]
    fn a_computer_is_reached_by_either_name_or_all() {
        let names = v(&["web1", "web1.lab.test"]);
        assert_eq!(host_via(&v(&["web1"]), &names).as_deref(), Some("Names this computer"));
        assert_eq!(host_via(&v(&["WEB1.lab.test"]), &names).as_deref(), Some("Names this computer"));
        assert_eq!(host_via(&v(&["ALL"]), &names).as_deref(), Some("Every host (ALL)"));
        assert_eq!(host_via(&v(&["ALL", "!web1"]), &names), None);
        assert_eq!(host_via(&v(&["web2", "10.0.0.0/8"]), &names), None);
    }
}
