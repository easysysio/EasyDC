//! Read-only domain health diagnostics ("test domain").
//!
//! Every check here runs over the same LDAP connection the rest of EasyDC
//! uses — no host access, no root, no process spawning. Checks that genuinely
//! require running commands on the DC (`samba-tool dbcheck`, SYSVOL ACL
//! consistency, `net ads testjoin`, service status) are deliberately absent.
//!
//! A check never aborts the report: anything that fails to run reports itself
//! as `SKIP` with the reason, so one broken partition cannot hide the rest of
//! the diagnosis.

use ldap3::{Scope, SearchEntry};
use serde::Serialize;
use std::collections::HashMap;

use crate::ldap::{self, base_dn_to_domain, LdapResult};
use crate::models::Server;
use crate::remediate;
use crate::sudo;

pub const PASS: &str = "pass";
pub const WARN: &str = "warn";
pub const FAIL: &str = "fail";
pub const SKIP: &str = "skip";

// ── result types ──────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Clone)]
pub struct CheckResult {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub status: &'static str,
    /// One-line verdict, always populated.
    pub summary: String,
    /// Supporting lines shown under the summary.
    pub detail: Vec<String>,
    /// What to do about it, in words.
    pub remediation: Option<String>,
    /// Changes EasyDC can make for this finding, each behind a preview.
    pub fixes: Vec<crate::remediate::Fix>,
    /// A page elsewhere in EasyDC that fixes it, relative to the server.
    pub link: Option<Link>,
    /// Stands for what the finding says, so a finding hidden "until it
    /// changes" comes back when it does. Set by [`HealthReport::tally`].
    pub fingerprint: String,
    /// Set when someone chose not to see this finding.
    pub hidden: Option<HiddenNote>,
}

#[derive(Debug, Serialize, Clone)]
pub struct Link {
    pub label: &'static str,
    /// Relative to /servers/:id/, e.g. "policy".
    pub path: &'static str,
}

impl CheckResult {
    fn new(id: &'static str, category: &'static str, title: &'static str) -> Self {
        CheckResult {
            id,
            category,
            title,
            status: SKIP,
            summary: String::new(),
            detail: Vec::new(),
            remediation: None,
            fixes: Vec::new(),
            link: None,
            fingerprint: String::new(),
            hidden: None,
        }
    }

    fn offer(mut self, fix: Option<crate::remediate::Fix>) -> Self {
        self.fixes.extend(fix);
        self
    }

    fn link(mut self, label: &'static str, path: &'static str) -> Self {
        self.link = Some(Link { label, path });
        self
    }

    fn set(mut self, status: &'static str, summary: impl Into<String>) -> Self {
        self.status = status;
        self.summary = summary.into();
        self
    }

    fn line(mut self, line: impl Into<String>) -> Self {
        self.detail.push(line.into());
        self
    }

    fn fix(mut self, hint: impl Into<String>) -> Self {
        self.remediation = Some(hint.into());
        self
    }

    fn skipped(self, why: impl Into<String>) -> Self {
        self.set(SKIP, why)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub domain: String,
    pub base_dn: String,
    pub checks: Vec<CheckResult>,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub skip_count: usize,
    /// Warnings and failures someone chose not to see: not in the counts above.
    pub hidden_count: usize,
    /// Wall-clock time the whole battery took, milliseconds.
    pub elapsed_ms: u128,
}

impl HealthReport {
    fn tally(mut self) -> Self {
        for c in &mut self.checks {
            c.fingerprint = fingerprint(c.status, &c.summary, &c.detail);
        }
        let shown = |status: &str| self.checks.iter().filter(|c| c.status == status && c.hidden.is_none()).count();
        self.pass_count = shown(PASS);
        self.warn_count = shown(WARN);
        self.fail_count = shown(FAIL);
        self.skip_count = shown(SKIP);
        self.hidden_count = self.checks.iter().filter(|c| c.hidden.is_some()).count();
        self
    }

    /// The report as someone sees it, with what was hidden marked so.
    pub fn with_hidden(mut self, rows: &[HiddenRow]) -> Self {
        for c in &mut self.checks {
            c.hidden = hidden_by(rows, c.id, c.status, &c.fingerprint).map(HiddenRow::note);
        }
        self.tally()
    }
}

// ── hidden findings ───────────────────────────────────────────────────────────

/// Every check's id, for what may be hidden. A test keeps it in step with
/// the checks themselves.
pub const CHECK_IDS: [&str; 24] = [
    "own_dc",
    "clock_skew",
    "functional_levels",
    "fsmo_roles",
    "dc_inventory",
    "samba_versions",
    "dns_srv",
    "replication",
    "sysvol",
    "ldaps",
    "machine_account_quota",
    "anonymous_bind",
    "delegation",
    "privileged_groups",
    "no_preauth",
    "user_spns",
    "krbtgt_password",
    "guest_account",
    "pre_windows_2000",
    "sudo_access",
    "password_policy",
    "stale_computers",
    "password_hygiene",
    "sudo_no_effect",
];

/// A finding someone chose not to see, as the database keeps it. An empty
/// fingerprint hides the check whatever it finds; otherwise only while it
/// finds the same thing.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct HiddenRow {
    pub check_id: String,
    pub fingerprint: String,
    pub reason: String,
    pub hidden_by: String,
    pub hidden_at: i64,
}

/// What the page says about a hidden finding.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HiddenNote {
    pub until_changed: bool,
    pub reason: String,
    pub by: String,
    /// The day it was hidden, YYYY-MM-DD (UTC).
    pub on: String,
}

impl HiddenRow {
    fn note(&self) -> HiddenNote {
        let (y, m, d) = civil_from_days(self.hidden_at.div_euclid(86_400));
        HiddenNote {
            until_changed: !self.fingerprint.is_empty(),
            reason: self.reason.clone(),
            by: self.hidden_by.clone(),
            on: format!("{y:04}-{m:02}-{d:02}"),
        }
    }
}

/// The row that hides this finding, if any. Only a warning or a failure can be
/// hidden: a check that passes again is shown as passed.
pub fn hidden_by<'a>(rows: &'a [HiddenRow], id: &str, status: &str, fingerprint: &str) -> Option<&'a HiddenRow> {
    if status != WARN && status != FAIL {
        return None;
    }
    rows.iter().find(|r| r.check_id == id && (r.fingerprint.is_empty() || r.fingerprint == fingerprint))
}

/// Stands for a finding's status and words: a new account in the list, or a
/// warning that became a failure, gives another one.
pub fn fingerprint(status: &str, summary: &str, detail: &[String]) -> String {
    // JSON keeps the lines apart: no two findings give the same text.
    let text = serde_json::json!([status, summary, detail]).to_string();
    openssl::sha::sha256(text.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

// ── shared context ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct DcInfo {
    pub name: String,
    pub site: String,
    pub dns_host_name: String,
    pub guid: String,
}

struct Ctx {
    base_dn: String,
    domain: String,
    config_dn: String,
    dcs: Vec<DcInfo>,
    /// Every DNS name found in the AD-integrated zones, lowercased, mapped to
    /// the record types present at that name.
    dns: HashMap<String, Vec<String>>,
    dns_error: Option<String>,
    /// The domain's own SID, `S-1-5-21-…`, for finding accounts by RID.
    domain_sid: Option<String>,
}

// ── low-level helpers ─────────────────────────────────────────────────────────

pub(crate) async fn search(
    conn: &mut ldap3::Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: Vec<&str>,
) -> LdapResult<Vec<SearchEntry>> {
    let (entries, _) = conn
        .with_timeout(crate::ldap::OP_TIMEOUT)
        .search(base, scope, filter, attrs)
        .await
        .map_err(crate::ldap::ldap_err)?
        .success()
        .map_err(crate::ldap::ldap_err)?;
    Ok(entries.into_iter().map(SearchEntry::construct).collect())
}

/// Base-scope read of a single object.
pub(crate) async fn read_one(
    conn: &mut ldap3::Ldap,
    dn: &str,
    attrs: Vec<&str>,
) -> LdapResult<SearchEntry> {
    search(conn, dn, Scope::Base, "(objectClass=*)", attrs)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| format!("{} not found", dn))
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since the civil epoch (1970-01-01). Howard Hinnant's algorithm.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The inverse of days_from_civil: (year, month, day) of a day number.
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 }, m, d)
}

/// Parse an LDAP GeneralizedTime (`20260818103000.0Z`) into a unix timestamp.
fn parse_generalized_time(s: &str) -> Option<i64> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 14 {
        return None;
    }
    let num = |a: usize, b: usize| digits[a..b].parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (h, mi, sec) = (num(8, 10)?, num(10, 12)?, num(12, 14)?);
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + sec)
}

/// Windows FILETIME (100ns ticks since 1601-01-01) to unix seconds.
pub(crate) fn filetime_to_unix(ft: i64) -> i64 {
    ft / 10_000_000 - 11_644_473_600
}

/// objectGUID is stored little-endian in its first three fields.
pub(crate) fn format_guid(b: &[u8]) -> String {
    if b.len() != 16 {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}",
        b[3], b[2], b[1], b[0],
        b[5], b[4],
        b[7], b[6],
        b[8], b[9],
        b[10..16].iter().map(|x| format!("{:02x}", x)).collect::<String>()
    )
}

/// First RDN value of a DN — `CN=DC1,CN=Servers,…` becomes `DC1`.
pub(crate) fn rdn_value(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|p| p.split_once('='))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

/// Split a DN into its RDN values, so positional lookups into the Sites tree
/// stay readable.
fn dn_parts(dn: &str) -> Vec<String> {
    dn.split(',').map(rdn_value).collect()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let hostport = rest.split('/').next()?;
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next()?.to_string()
    } else {
        hostport.split(':').next()?.to_string()
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{} {}", n, one)
    } else {
        format!("{} {}", n, many)
    }
}

// ── context building ──────────────────────────────────────────────────────────

/// Enumerate the domain controllers from the Sites container. Each nTDSDSA
/// object sits at `CN=NTDS Settings,CN=<server>,CN=Servers,CN=<site>,CN=Sites,…`,
/// so the server and site names come straight out of the DN, and the matching
/// server object carries the DNS host name.
pub(crate) async fn load_dcs(conn: &mut ldap3::Ldap, config_dn: &str) -> LdapResult<Vec<DcInfo>> {
    let sites_dn = format!("CN=Sites,{}", config_dn);
    let ntds = search(
        conn,
        &sites_dn,
        Scope::Subtree,
        "(objectClass=nTDSDSA)",
        vec!["objectGUID"],
    )
    .await?;

    let mut dcs = Vec::new();
    for e in ntds {
        let parts = dn_parts(&e.dn);
        // parts[0] = "NTDS Settings", [1] = server, [2] = "Servers", [3] = site
        let name = parts.get(1).cloned().unwrap_or_default();
        let site = parts.get(3).cloned().unwrap_or_default();
        let guid = e
            .bin_attrs
            .get("objectGUID")
            .or_else(|| e.bin_attrs.get("objectguid"))
            .and_then(|v| v.first())
            .map(|b| format_guid(b))
            .unwrap_or_default();

        // The parent of the NTDS Settings object is the server object.
        let server_dn = e.dn.split_once(',').map(|(_, parent)| parent).unwrap_or("").to_string();
        let dns_host_name = read_one(conn, &server_dn, vec!["dNSHostName"])
            .await
            .map(|s| attr_ci(&s, "dNSHostName"))
            .unwrap_or_default();

        dcs.push(DcInfo { name, site, dns_host_name, guid });
    }

    dcs.sort_by_key(|a| a.name.to_lowercase());
    Ok(dcs)
}

/// Build a map of every name held in the AD-integrated DNS zones to the record
/// types present at that name. Zones can live in any of three partitions and
/// `_msdcs` is frequently split into its own forest-wide zone, so records are
/// keyed by fully-qualified name rather than by (zone, node) — that way a
/// lookup does not need to know which layout this domain uses.
async fn load_dns(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<HashMap<String, Vec<String>>> {
    let partitions = [
        format!("CN=MicrosoftDNS,DC=DomainDnsZones,{}", base_dn),
        format!("CN=MicrosoftDNS,DC=ForestDnsZones,{}", base_dn),
        format!("CN=MicrosoftDNS,CN=System,{}", base_dn),
    ];

    let mut zones: Vec<(String, String)> = Vec::new();
    for p in &partitions {
        if let Ok(entries) = search(conn, p, Scope::OneLevel, "(objectClass=dnsZone)", vec!["dc"]).await {
            for e in entries {
                let name = attr_ci(&e, "dc");
                // Unlike the DNS management page, nothing is filtered here:
                // `_msdcs.<domain>` is exactly the zone these checks care about.
                if !name.is_empty() && name != "RootDNSServers" && !name.starts_with('.') {
                    zones.push((name.to_lowercase(), e.dn.clone()));
                }
            }
        }
    }

    if zones.is_empty() {
        return Err("No AD-integrated DNS zones found".to_string());
    }

    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (zone_name, zone_dn) in zones {
        let nodes = match search(
            conn,
            &zone_dn,
            Scope::OneLevel,
            "(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))",
            vec!["dc", "dnsRecord"],
        )
        .await
        {
            Ok(n) => n,
            Err(_) => continue,
        };

        for e in nodes {
            let node = attr_ci(&e, "dc");
            if node.is_empty() {
                continue;
            }
            let fqdn = if node == "@" {
                zone_name.clone()
            } else {
                format!("{}.{}", node.to_lowercase(), zone_name)
            };

            let raw: Vec<Vec<u8>> = e
                .bin_attrs
                .get("dnsRecord")
                .or_else(|| e.bin_attrs.get("dnsrecord"))
                .cloned()
                .unwrap_or_default();

            let types = map.entry(fqdn).or_default();
            for r in raw {
                if let Some((rtype, _, _)) = ldap::parse_dns_record_binary(&r)
                    && !types.contains(&rtype)
                {
                    types.push(rtype);
                }
            }
        }
    }

    Ok(map)
}

// ── case-insensitive attribute access ─────────────────────────────────────────
//
// Servers vary in the casing they echo back for requested attributes, so every
// read in this module goes through these rather than indexing `attrs` directly.

pub(crate) fn attr_ci(e: &SearchEntry, key: &str) -> String {
    let k = key.to_lowercase();
    e.attrs
        .iter()
        .find(|(name, _)| name.to_lowercase() == k)
        .and_then(|(_, v)| v.first())
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn attrs_ci(e: &SearchEntry, key: &str) -> Vec<String> {
    let k = key.to_lowercase();
    e.attrs
        .iter()
        .find(|(name, _)| name.to_lowercase() == k)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

pub(crate) fn int_ci(e: &SearchEntry, key: &str) -> i64 {
    attr_ci(e, key).parse().unwrap_or(0)
}

// ── time ──────────────────────────────────────────────────────────────────────

/// Clock skew is the most common single cause of sudden Kerberos failure:
/// MIT/AD default `clockskew` is 300s, past which every ticket request fails.
async fn check_clock_skew(conn: &mut ldap3::Ldap) -> CheckResult {
    let c = CheckResult::new("clock_skew", "Time", "Clock skew");
    let entry = match read_one(conn, "", vec!["currentTime"]).await {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Could not read rootDSE: {}", e)),
    };
    let raw = attr_ci(&entry, "currentTime");
    let dc_time = match parse_generalized_time(&raw) {
        Some(t) => t,
        None => return c.skipped(format!("Unparseable currentTime: '{}'", raw)),
    };

    let skew = (dc_time - now_unix()).abs();
    let c = c.line(format!("DC clock is {}s from this host's clock", skew));
    if skew >= 300 {
        c.set(FAIL, format!("{}s skew — past the 300s Kerberos limit", skew))
            .fix("Sync both hosts to the same NTP source. Above 300s all Kerberos authentication fails.")
    } else if skew >= 60 {
        c.set(WARN, format!("{}s skew — drifting toward the 300s Kerberos limit", skew))
            .fix("Check NTP on the DC (Samba DCs should serve time to domain members).")
    } else {
        c.set(PASS, format!("{}s skew", skew))
    }
}

// ── functional levels ─────────────────────────────────────────────────────────

pub(crate) fn functional_level_name(level: i64) -> &'static str {
    match level {
        0 => "2000",
        1 => "2003 interim",
        2 => "2003",
        3 => "2008",
        4 => "2008 R2",
        5 => "2012",
        6 => "2012 R2",
        7 => "2016",
        _ => "unknown",
    }
}

async fn check_functional_levels(conn: &mut ldap3::Ldap) -> CheckResult {
    let c = CheckResult::new("functional_levels", "Domain", "Functional levels");
    let entry = match read_one(
        conn,
        "",
        vec![
            "domainFunctionality",
            "forestFunctionality",
            "domainControllerFunctionality",
        ],
    )
    .await
    {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Could not read rootDSE: {}", e)),
    };

    let domain = int_ci(&entry, "domainFunctionality");
    let forest = int_ci(&entry, "forestFunctionality");
    let dc = int_ci(&entry, "domainControllerFunctionality");

    let c = c
        .line(format!("Domain: {} ({})", functional_level_name(domain), domain))
        .line(format!("Forest: {} ({})", functional_level_name(forest), forest))
        .line(format!("DC: {} ({})", functional_level_name(dc), dc));

    if domain < 4 || forest < 4 {
        c.set(
            WARN,
            format!(
                "Domain at {}, forest at {} — below 2008 R2",
                functional_level_name(domain),
                functional_level_name(forest)
            ),
        )
        .fix("Raising to 2008 R2 enables AES Kerberos and the Managed Service Account features Samba supports. Requires all DCs to support the target level.")
    } else {
        c.set(PASS, format!("Domain and forest at {} or better", functional_level_name(4)))
    }
}

// ── FSMO ──────────────────────────────────────────────────────────────────────

/// An FSMO role pointing at a DC that no longer exists is silent until the day
/// something needs that role — then RID allocation, schema changes or password
/// changes start failing with no obvious cause.
async fn check_fsmo(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("fsmo_roles", "Domain", "FSMO role holders");

    let roles = [
        ("Schema", format!("CN=Schema,{}", ctx.config_dn)),
        ("Domain Naming", format!("CN=Partitions,{}", ctx.config_dn)),
        ("PDC Emulator", ctx.base_dn.clone()),
        ("RID Master", format!("CN=RID Manager$,CN=System,{}", ctx.base_dn)),
        ("Infrastructure", format!("CN=Infrastructure,{}", ctx.base_dn)),
    ];

    let mut c = c;
    let mut broken = Vec::new();

    for (role, dn) in &roles {
        let owner = match read_one(conn, dn, vec!["fSMORoleOwner"]).await {
            Ok(e) => attr_ci(&e, "fSMORoleOwner"),
            Err(e) => {
                broken.push(role.to_string());
                c = c.line(format!("{}: could not read owner ({})", role, e));
                continue;
            }
        };

        if owner.is_empty() {
            broken.push(role.to_string());
            c = c.line(format!("{}: no owner set", role));
            continue;
        }

        // The owner is an NTDS Settings DN; the DC name is its parent RDN.
        let holder = dn_parts(&owner).get(1).cloned().unwrap_or_default();
        // Confirm the holder still exists rather than trusting the pointer.
        match read_one(conn, &owner, vec!["objectClass"]).await {
            Ok(_) => c = c.line(format!("{}: {}", role, holder)),
            Err(_) => {
                broken.push(role.to_string());
                c = c.line(format!("{}: {} — owner object does not exist", role, holder));
            }
        }
    }

    if broken.is_empty() {
        c.set(PASS, "All five roles held by live DCs")
    } else {
        c.set(
            FAIL,
            format!("{} unresolvable: {}", plural(broken.len(), "role", "roles"), broken.join(", ")),
        )
        .fix("Seizing an FSMO role is done with `samba-tool fsmo seize --role=<role>`, and only after confirming the old holder is permanently gone — seizing a role a live DC still holds splits the domain. EasyDC will not automate this.")
    }
}

// ── DC inventory ──────────────────────────────────────────────────────────────

async fn check_dc_inventory(ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("dc_inventory", "Domain", "Domain controllers");
    if ctx.dcs.is_empty() {
        return c
            .set(FAIL, "No domain controllers found in the Sites container")
            .fix("The configuration partition may be unreachable with the current bind account.");
    }

    let mut c = c;
    for dc in &ctx.dcs {
        let host = if dc.dns_host_name.is_empty() {
            "no dNSHostName".to_string()
        } else {
            dc.dns_host_name.clone()
        };
        c = c.line(format!("{} — site {}, {}", dc.name, dc.site, host));
    }

    let missing_host: Vec<&DcInfo> = ctx.dcs.iter().filter(|d| d.dns_host_name.is_empty()).collect();
    let count = ctx.dcs.len();

    if !missing_host.is_empty() {
        c.set(
            WARN,
            format!(
                "{} found, {} without a dNSHostName",
                plural(count, "DC", "DCs"),
                missing_host.len()
            ),
        )
        .fix("A DC with no dNSHostName cannot be located by clients through DNS.")
    } else if count == 1 {
        c.set(WARN, "Single domain controller — no redundancy")
            .fix("A second DC removes the single point of failure. `samba-tool domain join` handles the provisioning.")
    } else {
        let mut sites: Vec<&str> = ctx.dcs.iter().map(|d| d.site.as_str()).collect();
        sites.sort_unstable();
        sites.dedup();
        c.set(
            PASS,
            format!(
                "{} across {}",
                plural(count, "DC", "DCs"),
                plural(sites.len(), "site", "sites")
            ),
        )
    }
}

// ── DNS ───────────────────────────────────────────────────────────────────────

/// The SRV set below is what a domain member actually queries to find a DC. A
/// missing entry here presents as "cannot join the domain" or "no logon
/// servers available" long before anyone suspects DNS.
async fn check_dns_records(ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("dns_srv", "DNS", "Service location records");

    if let Some(err) = &ctx.dns_error {
        return c.skipped(format!("DNS zones unreadable: {}", err));
    }

    let d = &ctx.domain;
    // (name, record type, critical)
    let mut required: Vec<(String, &str, bool)> = vec![
        (format!("_ldap._tcp.{}", d), "SRV", true),
        (format!("_ldap._tcp.dc._msdcs.{}", d), "SRV", true),
        (format!("_kerberos._tcp.{}", d), "SRV", true),
        (format!("_kerberos._udp.{}", d), "SRV", true),
        (format!("_kerberos._tcp.dc._msdcs.{}", d), "SRV", false),
        (format!("_kpasswd._tcp.{}", d), "SRV", true),
        (format!("_kpasswd._udp.{}", d), "SRV", false),
        (format!("_gc._tcp.{}", d), "SRV", false),
        (format!("_ldap._tcp.gc._msdcs.{}", d), "SRV", false),
    ];
    for dc in &ctx.dcs {
        if !dc.dns_host_name.is_empty() {
            required.push((dc.dns_host_name.to_lowercase(), "A", true));
        }
        if !dc.guid.is_empty() {
            required.push((format!("{}._msdcs.{}", dc.guid, d), "CNAME", false));
        }
    }

    let mut missing_critical = Vec::new();
    let mut missing_optional = Vec::new();

    for (name, rtype, critical) in &required {
        let key = name.to_lowercase();
        let present = match ctx.dns.get(&key) {
            None => false,
            Some(types) => {
                if *rtype == "A" {
                    // A host answer of either family satisfies the lookup.
                    types.iter().any(|t| t == "A" || t == "AAAA")
                } else {
                    types.iter().any(|t| t == rtype)
                }
            }
        };
        if !present {
            if *critical {
                missing_critical.push(format!("{} ({})", name, rtype));
            } else {
                missing_optional.push(format!("{} ({})", name, rtype));
            }
        }
    }

    let mut c = c.line(format!(
        "Checked {} names against {} names present in AD-integrated DNS",
        required.len(),
        ctx.dns.len()
    ));
    for m in &missing_critical {
        c = c.line(format!("MISSING (critical): {}", m));
    }
    for m in &missing_optional {
        c = c.line(format!("missing: {}", m));
    }

    if !missing_critical.is_empty() {
        c.set(
            FAIL,
            format!("{} missing", plural(missing_critical.len(), "critical record", "critical records")),
        )
        .fix("Restart the `samba` service to have the DC re-register its records, or add them by hand under DNS Management. `samba_dnsupdate --verbose` on the DC shows exactly which updates fail.")
    } else if !missing_optional.is_empty() {
        c.set(
            WARN,
            format!("{} missing", plural(missing_optional.len(), "optional record", "optional records")),
        )
        .fix("Global-catalog and kpasswd records are only needed if you use those services, but their absence usually means dynamic registration is partly broken.")
    } else {
        c.set(PASS, "All expected SRV, host and GUID records present")
    }
}

// ── replication ───────────────────────────────────────────────────────────────

/// Every DC's inbound links, decoded from repsFrom (see replication.rs): a
/// failing or stale link fails the check, and the Replication page has the
/// detail.
async fn check_replication(server: &Server, conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("replication", "Replication", "Replication partners");

    if ctx.dcs.len() < 2 {
        return c.skipped("Single domain controller — nothing to replicate with");
    }

    let report = crate::replication::collect(server, conn, &ctx.base_dn, &ctx.config_dn, &ctx.dcs).await;
    let mut c = c;
    let mut unhealthy = 0;
    for dc in &report.dcs {
        if let Some(e) = &dc.error {
            c = c.line(format!("{}: could not be read ({})", dc.name, e));
            continue;
        }
        if dc.links.is_empty() {
            c = c.line(format!("{}: no inbound replication partners", dc.name));
            continue;
        }
        for l in dc.links.iter().filter(|l| l.status != "ok") {
            unhealthy += 1;
            c = c.line(format!("{} ← {} ({}): {}", dc.name, l.source, l.partition, l.note));
        }
    }
    let silent: Vec<&str> =
        report.dcs.iter().filter(|d| d.error.is_none() && d.links.is_empty()).map(|d| d.name.as_str()).collect();

    if report.fail > 0 || !silent.is_empty() {
        c.set(
            FAIL,
            if silent.is_empty() {
                format!("{} failing", plural(report.fail, "replication link", "replication links"))
            } else {
                format!("No inbound replication on {}", silent.join(", "))
            },
        )
        .fix(if silent.is_empty() {
            "Open the Replication page for each link's error. `samba-tool drs showrepl` on the DC shows the same; a DC that stops replicating silently drifts apart from the others."
        } else {
            "Just after a DC joins, this is normal for about 10 minutes, until Samba adds the links from the new DC by itself. Otherwise run `samba-tool drs showrepl` on that DC: a DC that receives from no one silently drifts apart from the others."
        })
    } else if report.warn > 0 || report.unreachable > 0 {
        c.set(
            WARN,
            if report.unreachable > 0 {
                format!("{} could not be read", plural(report.unreachable, "DC", "DCs"))
            } else {
                format!("{} to look at", plural(unhealthy, "replication link", "replication links"))
            },
        )
        .fix("The Replication page shows each DC's partners and when they last succeeded.")
    } else {
        c.set(
            PASS,
            format!(
                "{} healthy across {}",
                plural(report.ok, "replication link", "replication links"),
                plural(report.dcs.len(), "DC", "DCs")
            ),
        )
    }
}

// ── LDAPS ─────────────────────────────────────────────────────────────────────

/// One DC's certificate, as the LDAPS check read it.
#[derive(Debug)]
struct CertRead {
    name: String,
    host: String,
    /// EasyDC is connected to this DC, so it is up.
    in_use: bool,
    dates: Result<crate::certificate::Dates, String>,
}

/// The port the DCs serve LDAPS on: the one in an `ldaps://` URL, else 636.
fn ldaps_port(url: &str) -> u16 {
    let ldaps = url.trim_start().to_ascii_lowercase().starts_with("ldaps://");
    if ldaps { ldap::url_place(url).1 } else { 636 }
}

/// Read every DC's certificate at once, and that of `in_use`, the DC EasyDC
/// is connected to, if it is not among them by name.
async fn read_certificates(dcs: &[DcInfo], in_use: &str, port: u16) -> Vec<CertRead> {
    use std::net::SocketAddr;
    let wait = std::time::Duration::from_secs(5);
    let mut wanted: Vec<(String, String, bool)> = dcs
        .iter()
        .map(|d| {
            let host = d.dns_host_name.trim_end_matches('.').to_string();
            let used = host.eq_ignore_ascii_case(in_use);
            (d.name.clone(), host, used)
        })
        .collect();
    let named = wanted.iter().any(|w| w.2);
    if !named {
        wanted.push((in_use.to_string(), in_use.to_string(), true));
    }

    let mut tasks = tokio::task::JoinSet::new();
    for (i, (_, host, _)) in wanted.iter().enumerate() {
        if !host.is_empty() {
            let host = host.clone();
            tasks.spawn_blocking(move || (i, crate::certificate::read(&host, port, wait)));
        }
    }
    let mut read: Vec<Option<Result<(crate::certificate::Dates, SocketAddr), String>>> =
        wanted.iter().map(|_| None).collect();
    while let Some(done) = tasks.join_next().await {
        if let Ok((i, r)) = done {
            read[i] = Some(r);
        }
    }

    // A URL with an address, not a name, still points at one of the DCs.
    if !named && wanted.len() > 1 {
        let last = wanted.len() - 1;
        let at = |r: &Option<Result<(crate::certificate::Dates, SocketAddr), String>>| match r {
            Some(Ok((_, a))) => Some(a.ip()),
            _ => None,
        };
        if let Some(ip) = at(&read[last])
            && let Some(j) = (0..last).find(|&j| at(&read[j]) == Some(ip))
        {
            wanted[j].2 = true;
            wanted.pop();
            read.pop();
        }
    }

    wanted
        .into_iter()
        .zip(read)
        .map(|((name, host, in_use), r)| CertRead {
            dates: match r {
                Some(Ok((d, _))) => Ok(d),
                Some(Err(e)) => Err(e),
                None if host.is_empty() => Err("it has no DNS name".to_string()),
                None => Err("the read did not finish".to_string()),
            },
            name,
            host,
            in_use,
        })
        .collect()
}

/// Every DC's SYSVOL against the PDC emulator's. Samba does not replicate
/// SYSVOL, so a GPO changed on one DC is not on the others until the admin's
/// own sync copies it.
fn judge_sysvol(report: LdapResult<crate::drift::Report>) -> CheckResult {
    let c = CheckResult::new("sysvol", "Replication", "SYSVOL on every DC").link("Open Group Policy", "gpo");
    let report = match report {
        Ok(r) => r,
        Err(e) => return c.skipped(format!("Could not compare SYSVOL: {e}")),
    };
    let mut c = c;
    let mut failed = 0;
    for g in report.drifted() {
        let differs: Vec<String> =
            g.cells.iter().filter(|cell| cell.state.is_drift()).map(|cell| format!("{} on {}", cell.label.to_lowercase(), cell.dc)).collect();
        if !differs.is_empty() {
            failed += 1;
            let sudo = if g.sudo { " (holds sudo rules)" } else { "" };
            c = c.line(format!("{}{sudo}: {}", g.name, differs.join(", ")));
        }
        for note in &g.notes {
            c = c.line(format!("{}: {note}", g.name));
        }
    }
    // Notes other than permissions Windows cannot read, which a sync does not fix.
    let mut warned = report.drifted().any(|g| g.notes.len() > usize::from(!g.windows_unreadable.is_empty()));
    let unreadable = report.gpos.iter().any(|g| !g.windows_unreadable.is_empty());
    for d in report.unread() {
        c = c.line(format!("{} could not be read: {}", d.name, d.error.as_deref().unwrap_or("")));
        warned = true;
    }
    for d in &report.dcs {
        if let Some(n) = &d.note {
            c = c.line(format!("{}: {n}", d.name));
        }
    }
    for cell in report.scripts.iter().filter(|cell| cell.state.is_drift()) {
        c = c.line(format!("The scripts folder, which holds logon scripts, is {} on {}", cell.label.to_lowercase(), cell.dc));
        warned = true;
    }
    for o in &report.orphans {
        c = c.line(format!("{} on {} has no GPO in the directory", o.folder, o.dc));
        warned = true;
    }
    let copy_hint = format!(
        "Copy SYSVOL from {}, the PDC emulator, to the other DCs with your SYSVOL sync, such as rsync with extended attributes as Samba's wiki describes. If the permissions do not come along, run `samba-tool ntacl sysvolreset` on each DC it copied to.",
        if report.pdc.is_empty() { "the PDC emulator".to_string() } else { report.pdc.clone() }
    );
    let repair_hint = "For permissions Windows cannot read, open the GPO on the Group Policy page and click Repair permissions, or run `samba-tool ntacl sysvolreset` on each DC named.";
    let hint = |copy: bool| match (copy, unreadable) {
        (true, true) => format!("{copy_hint} {repair_hint}"),
        (true, false) => copy_hint.clone(),
        _ => repair_hint.to_string(),
    };
    let gpos = |n: usize| if n == 1 { "1 GPO".to_string() } else { format!("{n} GPOs") };
    if failed > 0 {
        let what = if failed == 1 { "1 GPO is".to_string() } else { format!("{failed} GPOs are") };
        return c.set(FAIL, format!("{what} not the same on every DC, so clients get different settings depending on the DC they ask")).fix(hint(true));
    }
    if warned {
        return c.set(WARN, "Every GPO is the same on the DCs that were read, but something needs a look").fix(hint(true));
    }
    if unreadable {
        return c.set(WARN, "Windows cannot read the permissions of some GPO folders, so GPMC reports errors on them").fix(hint(false));
    }
    if report.dcs.len() < 2 {
        return c.set(PASS, format!("One DC: {}, matching the directory", gpos(report.gpos.len())));
    }
    let on = if report.dcs.len() == 2 { "both DCs".to_string() } else { format!("all {} DCs", report.dcs.len()) };
    c.set(PASS, format!("{}, the same on {on}", gpos(report.gpos.len())))
}

async fn check_ldaps(server: &Server, dcs: &[DcInfo], in_use: &str) -> CheckResult {
    let c = CheckResult::new("ldaps", "Security", "LDAPS availability and certificate");
    if in_use.is_empty() {
        return c.skipped(format!("Could not parse a host from '{}'", server.ldap_url));
    }
    let port = ldaps_port(&server.ldap_url);
    judge_ldaps(&read_certificates(dcs, in_use, port).await, port, crate::db::unix_now(), c)
}

/// Trust is not judged: self-signed is normal for Samba. This check is about
/// LDAPS being there, and the certificates' dates.
fn judge_ldaps(reads: &[CertRead], port: u16, now: i64, c: CheckResult) -> CheckResult {
    use crate::certificate::when;
    if let Some(r) = reads.iter().find(|r| r.in_use && r.dates.is_err()) {
        let e = r.dates.as_ref().err().map(String::as_str).unwrap_or_default();
        return c
            .set(FAIL, format!("LDAPS not available on {}: {}", r.host, e))
            .line("Password resets and any other unicodePwd write require LDAPS.")
            .fix(format!(
                "Samba serves LDAPS on {port} using the certificate in `/var/lib/samba/private/tls/`. Check the service is listening and the firewall allows {port}."
            ));
    }

    let many = reads.len() > 1;
    let whose = |r: &CertRead| if many { format!("{}'s certificate", r.name) } else { "Certificate".to_string() };
    let mut c = c;
    let (mut expired, mut early, mut soon, mut unread) = (Vec::new(), Vec::new(), Vec::new(), 0);
    let mut soonest: Option<i64> = None;
    for r in reads {
        let prefix = if many { format!("{}: ", r.name) } else { String::new() };
        match &r.dates {
            Ok(d) => {
                let days = d.days_left(now);
                if d.expired(now) {
                    expired.push(format!("{} expired on {}", whose(r), when(d.not_after)));
                } else if d.not_yet_valid(now) {
                    early.push(format!("{} is not valid until {}", whose(r), when(d.not_before)));
                } else if days <= 30 {
                    soon.push(format!("{} expires in {}", whose(r), plural(days.max(0) as usize, "day", "days")));
                }
                soonest = Some(soonest.map_or(days, |s| s.min(days)));
                let valid = if many { "valid" } else { "Certificate valid" };
                c = c.line(format!("{prefix}{valid} from {} to {}", when(d.not_before), when(d.not_after)));
            }
            Err(e) => {
                unread += 1;
                c = c.line(format!("{prefix}not read: {e}. The DC checks say whether it is down."));
            }
        }
    }
    let not_read = if unread > 0 { format!("; {} not read", plural(unread, "DC", "DCs")) } else { String::new() };

    if !expired.is_empty() || !early.is_empty() {
        let mut fix = Vec::new();
        if !expired.is_empty() {
            fix.push("Replace an expired certificate in `/var/lib/samba/private/tls/` and restart samba. Clients that check it, EasyDC among them, refuse LDAPS until then.");
        }
        if !early.is_empty() {
            fix.push("A certificate not valid yet means a clock is probably wrong, on the DC or on the machine that made it. Check it with `timedatectl`.");
        }
        let found: Vec<String> = expired.into_iter().chain(early).collect();
        c.set(FAIL, found.join("; ")).fix(fix.join(" "))
    } else if !soon.is_empty() {
        c.set(WARN, soon.join("; ")).fix("Renew before expiry — password resets stop working the moment LDAPS fails.")
    } else {
        match soonest {
            None => c.skipped(format!("No DC's certificate could be read on port {port}")),
            Some(days) if !many => c.set(PASS, format!("LDAPS reachable, certificate valid for {days} days")),
            Some(days) => c.set(
                PASS,
                format!(
                    "LDAPS reachable on {}; the first certificate to expire has {days} days left{not_read}",
                    plural(reads.len() - unread, "DC", "DCs")
                ),
            ),
        }
    }
}

// ── security posture ──────────────────────────────────────────────────────────

/// The default of 10 lets any authenticated user join ten machines to the
/// domain, which is a well-worn path in privilege-escalation write-ups.
async fn check_machine_account_quota(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("machine_account_quota", "Security", "Machine account quota");

    let quota = match remediate::machine_account_quota(conn, &ctx.base_dn).await {
        Ok(Some(q)) => q,
        Ok(None) => return c.skipped("Attribute not set on this domain"),
        Err(e) => return c.skipped(format!("Could not read domain object: {}", e)),
    };
    let c = c.line(format!("ms-DS-MachineAccountQuota = {}", quota));

    if quota > 0 {
        c.set(WARN, format!("Any authenticated user can join {} machines", quota))
            .fix("Set ms-DS-MachineAccountQuota to 0 and delegate machine joins to a specific group instead.")
            .offer(remediate::quota_fix(Some(quota)))
    } else {
        c.set(PASS, "Unprivileged users cannot join machines")
    }
}

/// The seventh character of dSHeuristics controls anonymous LDAP operations.
async fn check_anonymous_bind(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("anonymous_bind", "Security", "Anonymous LDAP access");

    let dn = format!(
        "CN=Directory Service,CN=Windows NT,CN=Services,{}",
        ctx.config_dn
    );
    let entry = match read_one(conn, &dn, vec!["dSHeuristics"]).await {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Could not read Directory Service object: {}", e)),
    };

    let h = attr_ci(&entry, "dSHeuristics");
    if h.is_empty() {
        return c
            .set(PASS, "Anonymous LDAP operations disabled (dSHeuristics unset)")
            .line("An unset dSHeuristics means the default, which denies anonymous operations.");
    }

    let c = c.line(format!("dSHeuristics = {}", h));
    if h.chars().nth(6) == Some('2') {
        c.set(WARN, "Anonymous LDAP operations are enabled")
            .fix("Clear the 7th character of dSHeuristics unless an application genuinely requires anonymous binds.")
    } else {
        c.set(PASS, "Anonymous LDAP operations disabled")
    }
}

/// Accounts trusted for unconstrained delegation can impersonate any user who
/// authenticates to them. Domain controllers hold this legitimately; nothing
/// else should without a deliberate reason.
async fn check_delegation(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("delegation", "Security", "Unconstrained delegation");

    let entries = match search(
        conn,
        &ctx.base_dn,
        Scope::Subtree,
        "(userAccountControl:1.2.840.113556.1.4.803:=524288)",
        vec!["sAMAccountName", "primaryGroupID"],
    )
    .await
    {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };

    // primaryGroupID 516 is Domain Controllers — expected to hold this flag.
    let flagged: Vec<String> = entries
        .iter()
        .filter(|e| int_ci(e, "primaryGroupID") != 516)
        .map(|e| attr_ci(e, "sAMAccountName"))
        .filter(|n| !n.is_empty())
        .collect();

    let dc_count = entries.iter().filter(|e| int_ci(e, "primaryGroupID") == 516).count();
    let mut c = c.line(format!(
        "{} hold the flag legitimately",
        plural(dc_count, "domain controller", "domain controllers")
    ));
    for f in &flagged {
        c = c.line(format!("Unconstrained: {}", f));
    }

    if flagged.is_empty() {
        c.set(PASS, "Only domain controllers are trusted for delegation")
    } else {
        c.set(
            WARN,
            format!("{} outside the DCs", plural(flagged.len(), "account", "accounts")),
        )
        .fix("Replace unconstrained delegation with constrained delegation (msDS-AllowedToDelegateTo), or clear the flag if it is not needed.")
    }
}

async fn check_privileged_groups(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("privileged_groups", "Security", "Privileged group membership");

    let scan = match remediate::privileged_members(conn, &ctx.base_dn).await {
        Ok(s) => s,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };

    let mut c = c;
    for l in &scan.lines {
        c = c.line(l.clone());
    }
    for d in &scan.disabled {
        c = c.line(if d.via.is_empty() {
            format!(
                "Disabled but still privileged: {} (in {}, through its primary group — change that in the account's properties)",
                d.user_name,
                d.grants.join(", ")
            )
        } else {
            format!("Disabled but still privileged: {} (in {})", d.user_name, d.grants.join(", "))
        });
    }
    if scan.fell_back {
        c = c.line("Nested groups were not followed: this server did not accept LDAP_MATCHING_RULE_IN_CHAIN.");
    }

    if !scan.disabled.is_empty() {
        c.set(
            WARN,
            format!(
                "{} disabled but still in a privileged group",
                plural(scan.disabled.len(), "account", "accounts")
            ),
        )
        .fix("A disabled account in Domain Admins is a re-enable away from full control. Remove the membership rather than relying on the disabled flag.")
        .offer(remediate::privileged_fix(&scan))
    } else if scan.total == 0 {
        c.skipped("No privileged groups readable with this bind account")
    } else if scan.fell_back {
        c.set(PASS, format!("{} across the four privileged groups, all enabled", plural(scan.total, "member", "members")))
    } else {
        c.set(
            PASS,
            format!(
                "{} across the four privileged groups, nested groups expanded, all enabled",
                plural(scan.total, "account", "accounts")
            ),
        )
    }
}

/// AD stores durations as negative 100-nanosecond intervals, and i64::MIN
/// means "never". Returns None for never, otherwise the span in seconds.
fn interval_seconds(raw: i64) -> Option<i64> {
    if raw == i64::MIN || raw == 0 {
        return None;
    }
    Some(raw.saturating_neg() / 10_000_000)
}

fn days(raw: i64) -> Option<i64> {
    interval_seconds(raw).map(|s| s / 86_400)
}

fn minutes(raw: i64) -> Option<i64> {
    interval_seconds(raw).map(|s| s / 60)
}

/// DOMAIN_PASSWORD_COMPLEX, the first bit of pwdProperties.
const PWD_COMPLEX: i64 = 0x1;

/// The domain password and lockout policy — what `samba-tool domain
/// passwordsettings show` reports, read straight off the domain head.
async fn check_password_policy(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("password_policy", "Security", "Password and lockout policy");

    let entry = match read_one(
        conn,
        &ctx.base_dn,
        vec![
            "minPwdLength",
            "pwdProperties",
            "pwdHistoryLength",
            "maxPwdAge",
            "minPwdAge",
            "lockoutThreshold",
            "lockoutDuration",
            "lockOutObservationWindow",
        ],
    )
    .await
    {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Could not read the domain object: {}", e)),
    };
    judge_password_policy(c, &entry)
}

/// The maximum age is shown but never a warning: NIST advises against making
/// people change passwords on a schedule (SP 800-63B).
fn judge_password_policy(c: CheckResult, entry: &SearchEntry) -> CheckResult {
    let min_len = int_ci(entry, "minPwdLength");
    let props = int_ci(entry, "pwdProperties");
    let history = int_ci(entry, "pwdHistoryLength");
    let max_age = attr_ci(entry, "maxPwdAge").parse::<i64>().unwrap_or(i64::MIN);
    let lockout_threshold = int_ci(entry, "lockoutThreshold");
    let lockout_duration = attr_ci(entry, "lockoutDuration").parse::<i64>().unwrap_or(0);

    let complexity = (props & PWD_COMPLEX) != 0;
    let mut c = c
        .line(format!("Minimum length: {}", min_len))
        .line(format!(
            "Complexity: {}",
            if complexity { "required" } else { "not required" }
        ))
        .line(format!("History: {}", if history == 0 { "not kept".to_string() } else { format!("{} passwords", history) }))
        .line(match days(max_age) {
            Some(d) => format!("Maximum age: {} days", d),
            None => "Maximum age: passwords never expire".to_string(),
        })
        .line(match lockout_threshold {
            0 => "Lockout: disabled — password guessing is unlimited".to_string(),
            n => format!(
                "Lockout: after {} bad attempts, for {}",
                n,
                match minutes(lockout_duration) {
                    Some(m) => format!("{} minutes", m),
                    None => "until an administrator unlocks".to_string(),
                }
            ),
        });

    // Weighted by what actually lets an attacker in: no minimum length at all
    // is a failure, the rest weaken the domain without opening it outright.
    let mut weak: Vec<&str> = Vec::new();
    if !complexity {
        weak.push("complexity off");
    }
    if lockout_threshold == 0 {
        weak.push("no lockout");
    }
    if history == 0 {
        weak.push("no history");
    }

    if min_len == 0 {
        c = c.fix("Set a minimum length with `samba-tool domain passwordsettings set --min-pwd-length=8`, or from the Password Policy page.");
        c.set(FAIL, "No minimum password length — an empty password is allowed")
            .link("Open Password Policy", "policy")
    } else if min_len < 7 || !weak.is_empty() {
        let mut parts = weak;
        if min_len < 7 {
            parts.insert(0, "short minimum length");
        }
        c = c.fix("Samba's own defaults are 7 characters, with complexity required. The Password Policy page edits these.");
        c.set(WARN, format!("Weaker than Samba's defaults: {}", parts.join(", ")))
            .link("Open Password Policy", "policy")
    } else {
        c.set(PASS, format!("Minimum {} characters, complexity required, lockout enabled", min_len))
    }
}

// ── hygiene ───────────────────────────────────────────────────────────────────

async fn check_stale_computers(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("stale_computers", "Hygiene", "Stale computer accounts");

    let scan = match remediate::stale_computers(conn, &ctx.base_dn).await {
        Ok(s) => s,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };

    let mut c = c.line(format!("{} enabled computer accounts", scan.enabled));
    for sc in scan.stale.iter().take(15) {
        c = c.line(if sc.is_dc {
            format!("{} — last logon {} days ago (a domain controller: not offered for disabling)", sc.name, sc.days)
        } else {
            format!("{} — last logon {} days ago", sc.name, sc.days)
        });
    }
    if scan.stale.len() > 15 {
        c = c.line(format!("… and {} more", scan.stale.len() - 15));
    }

    if scan.stale.is_empty() {
        c.set(PASS, format!("No computer inactive for over {} days", remediate::STALE_DAYS))
    } else {
        c.set(
            WARN,
            format!(
                "{} inactive for over {} days",
                plural(scan.stale.len(), "computer", "computers"),
                remediate::STALE_DAYS
            ),
        )
        .fix("Disable rather than delete first — a deleted computer account cannot be un-joined cleanly if the machine comes back.")
        .offer(remediate::stale_computer_fix(&scan))
    }
}

async fn check_password_hygiene(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("password_hygiene", "Hygiene", "Account password flags");

    let scan = match remediate::password_flags(conn, &ctx.base_dn).await {
        Ok(s) => s,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };
    judge_password_flags(c, &scan)
}

/// Passwords that never expire are in the reports, not here.
fn judge_password_flags(c: CheckResult, scan: &remediate::PasswordFlagScan) -> CheckResult {
    let mut c = c.line(format!("{} enabled user accounts", scan.enabled));
    if !scan.not_required.is_empty() {
        let names: Vec<&str> = scan.not_required.iter().map(|a| a.name.as_str()).collect();
        c = c.line(format!("Password not required: {}", names.join(", ")));
    }
    if scan.must_change > 0 {
        c = c.line(format!("{} must change password at next logon", scan.must_change));
    }

    if !scan.not_required.is_empty() {
        c.set(
            FAIL,
            format!("{} can have an empty password", plural(scan.not_required.len(), "account", "accounts")),
        )
        .fix("Clear the PASSWD_NOTREQD flag (0x0020) on these accounts and set a real password.")
        .offer(remediate::password_flag_fix(scan))
    } else {
        c.set(PASS, "No account can have an empty password")
    }
}

// ── Kerberos and default accounts ─────────────────────────────────────────────

const UAC_DISABLED: i64 = 0x0002;
const UAC_DONT_REQ_PREAUTH: i64 = 0x0040_0000;
/// Not disabled.
const ENABLED: &str = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";
/// How many accounts a finding names before "… and N more".
const LISTED: usize = 15;
/// How many accounts are asked whether they are admins: a few searches each.
const ASKED: usize = 50;

/// An account a check found, and why it is an admin if it is one.
#[derive(Debug, Clone, PartialEq)]
struct Found {
    name: String,
    admin: Option<String>,
}

/// The accounts matching `filter`, each asked whether it is an admin: by
/// group membership read now, not `adminCount`, which Samba does not keep up.
async fn found_accounts(conn: &mut ldap3::Ldap, ctx: &Ctx, filter: &str) -> LdapResult<(Vec<Found>, bool)> {
    let entries = search(conn, &ctx.base_dn, Scope::Subtree, filter, vec!["sAMAccountName"]).await?;
    let powerful = ldap::Powerful::read(conn, &ctx.base_dn).await.ok();
    let mut asked_all = powerful.is_some();
    let mut found = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let name = attr_ci(e, "sAMAccountName");
        let admin = match &powerful {
            Some(p) if i < ASKED => p.reason(conn, &e.dn).await.unwrap_or_else(|_| {
                asked_all = false;
                None
            }),
            _ => {
                asked_all = false;
                None
            }
        };
        found.push(Found { name, admin });
    }
    // Admins first, then by name.
    found.sort_by(|a, b| b.admin.is_some().cmp(&a.admin.is_some()).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok((found, asked_all))
}

/// Name the accounts, admins first, and say if some could not be asked.
fn list_found(mut c: CheckResult, found: &[Found], asked_all: bool) -> CheckResult {
    for f in found.iter().take(LISTED) {
        c = c.line(match &f.admin {
            Some(why) => format!("{} ({why})", f.name),
            None => f.name.clone(),
        });
    }
    if found.len() > LISTED {
        c = c.line(format!("… and {} more", found.len() - LISTED));
    }
    if !asked_all && !found.is_empty() {
        c = c.line("EasyDC could not tell whether every account is an admin.");
    }
    c
}

/// Without pre-authentication, anyone can ask the DC for data encrypted with
/// the account's password and guess the password offline (AS-REP roasting).
async fn check_no_preauth(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("no_preauth", "Security", "Kerberos pre-authentication");
    let filter = format!("(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:={UAC_DONT_REQ_PREAUTH}){ENABLED})");
    match found_accounts(conn, ctx, &filter).await {
        Ok((found, asked_all)) => judge_no_preauth(c, &found, asked_all),
        Err(e) => c.skipped(format!("Search failed: {}", e)),
    }
}

fn judge_no_preauth(c: CheckResult, found: &[Found], asked_all: bool) -> CheckResult {
    if found.is_empty() {
        return c.set(PASS, "Every enabled account needs Kerberos pre-authentication");
    }
    let admins = found.iter().filter(|f| f.admin.is_some()).count();
    let c = list_found(c, found, asked_all).fix(
        "Turn on Kerberos pre-authentication for these accounts: clear \"Do not require Kerberos preauthentication\" (0x400000 in userAccountControl). Without it, anyone can get data encrypted with the password and guess the password offline.",
    );
    let summary = format!("{} without Kerberos pre-authentication", plural(found.len(), "account", "accounts"));
    if admins > 0 {
        c.set(FAIL, format!("{summary}, {} of them an admin", admins))
    } else {
        c.set(WARN, summary)
    }
}

/// Any domain user can ask for a ticket to a user's SPN and guess the
/// password offline (Kerberoasting). Computer passwords are long and random,
/// so only user accounts are reported.
async fn check_user_spns(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("user_spns", "Security", "User accounts with SPNs").link("SPNs", "spns");
    let filter = format!("(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*){ENABLED})");
    match found_accounts(conn, ctx, &filter).await {
        Ok((found, asked_all)) => judge_user_spns(c, &found, asked_all),
        Err(e) => c.skipped(format!("Search failed: {}", e)),
    }
}

fn judge_user_spns(c: CheckResult, found: &[Found], asked_all: bool) -> CheckResult {
    if found.is_empty() {
        return c.set(PASS, "No enabled user account has an SPN");
    }
    let admins = found.iter().filter(|f| f.admin.is_some()).count();
    let c = list_found(c, found, asked_all).fix(
        "Any domain user can get a ticket for these SPNs and try to guess the account's password offline. Give the account a long random password, or move the service to a computer account. Never use an admin account for a service.",
    );
    let summary = format!("{} with an SPN", plural(found.len(), "user account", "user accounts"));
    if admins > 0 {
        c.set(FAIL, format!("{summary}, {} of them an admin", admins))
    } else {
        c.set(WARN, summary)
    }
}

/// The sudo rules, and what the directory knows of the names in them. None on
/// a domain without sudo's schema.
async fn read_sudo(conn: &mut ldap3::Ldap, base_dn: &str) -> SudoRead {
    let schema_dn = crate::fsmo::Partitions::read(conn, base_dn).await.schema;
    if !sudo::schema(conn, &schema_dn).await?.ready() {
        return Ok(None);
    }
    let rules = sudo::list(conn, base_dn, now_unix()).await?;
    let named = sudo::look_up(conn, base_dn, &sudo::names_in(&rules)).await?;
    Ok(Some((rules, named)))
}

type SudoRead = LdapResult<Option<(Vec<sudo::Rule>, Vec<sudo::Named>)>>;

/// Who the sudo rules let in: a big group with every command, a name that is
/// gone, a disabled account.
fn check_sudo_access(read: &SudoRead) -> CheckResult {
    let c = CheckResult::new("sudo_access", "Security", "Who sudo rules name").link("Sudo rules", "sudo");
    match read {
        Err(e) => c.skipped(format!("The sudo rules could not be read: {e}")),
        Ok(None) => c.set(PASS, "The domain has no sudo rules"),
        Ok(Some((rules, named))) => judge_sudo_access(c, rules, named),
    }
}

/// Rules that look as if they grant something, and do not.
fn check_sudo_no_effect(read: &SudoRead) -> CheckResult {
    let c = CheckResult::new("sudo_no_effect", "Hygiene", "Sudo rules that do nothing").link("Sudo rules", "sudo");
    match read {
        Err(e) => c.skipped(format!("The sudo rules could not be read: {e}")),
        Ok(None) => c.set(PASS, "The domain has no sudo rules"),
        Ok(Some((rules, _))) => judge_sudo_no_effect(c, rules),
    }
}

/// Samba returns a rule's values in no set order, so the lines are sorted: a
/// finding hidden until it changes must not come back for nothing.
fn list_sorted(mut c: CheckResult, kinds: Vec<Vec<String>>) -> CheckResult {
    let mut lines = Vec::new();
    for mut kind in kinds {
        kind.sort();
        kind.dedup();
        lines.extend(kind);
    }
    let more = lines.len().saturating_sub(LISTED);
    for l in lines.into_iter().take(LISTED) {
        c = c.line(l);
    }
    if more > 0 {
        c = c.line(format!("… and {more} more"));
    }
    c
}

fn judge_sudo_access(c: CheckResult, rules: &[sudo::Rule], named: &[sudo::Named]) -> CheckResult {
    if rules.is_empty() {
        return c.set(PASS, "The domain has no sudo rules");
    }
    let (mut broad, mut disabled, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    let mut hints = Vec::new();
    let mut flagged = 0;
    for r in rules.iter().filter(|r| r.state != sudo::State::Ended) {
        let before = broad.len() + disabled.len() + missing.len();
        let mut many = Vec::new();
        for (left_out, name) in r.users.iter().map(|u| sudo::normal(u)) {
            if name == "ALL" {
                if !left_out {
                    many.push("everyone (ALL)".to_string());
                }
                continue;
            }
            let Some(n) = named.iter().find(|n| n.value == name) else { continue };
            if !n.found {
                let what = if name.starts_with('%') { "group" } else { "user" };
                let plain = name.trim_start_matches('%');
                missing.push(if left_out {
                    format!("{}: leaves out the {what} {plain}, which is not in the directory", r.name)
                } else {
                    format!("{}: names the {what} {plain}, which is not in the directory", r.name)
                });
            } else if !left_out && n.disabled {
                disabled.push(format!("{}: names {name}, a disabled account", r.name));
            } else if !left_out && n.big {
                many.push(name);
            }
        }
        if !many.is_empty() && r.commands.iter().any(|c| c == "ALL") {
            many.sort();
            let everywhere = if r.hosts.iter().any(|h| h == "ALL") { ", on every server" } else { "" };
            broad.push(format!("{}: every command for {}{everywhere}", r.name, many.join(", ")));
        }
        if broad.len() + disabled.len() + missing.len() > before {
            flagged += 1;
        }
    }
    if flagged == 0 {
        return c.set(PASS, "No sudo rule gives every command to a big group, or names a missing or disabled account");
    }
    if !broad.is_empty() {
        hints.push("Every command for a big group makes each of its members root: name a small group, or only the commands they need.");
    }
    if !disabled.is_empty() {
        hints.push("A disabled account gets its rules back when it is enabled again: take it off the rule if it is gone for good.");
    }
    if !missing.is_empty() {
        hints.push("A name that is not in the directory may be mistyped, renamed or deleted, and whoever is given that name later gets the rule: correct it or take it off. If it is an account local to the servers, hide this finding until it changes.");
    }
    list_sorted(c, vec![broad, disabled, missing])
        .fix(hints.join(" "))
        .set(WARN, format!("{} to look at", plural(flagged, "sudo rule", "sudo rules")))
}

fn judge_sudo_no_effect(c: CheckResult, rules: &[sudo::Rule]) -> CheckResult {
    if rules.is_empty() {
        return c.set(PASS, "The domain has no sudo rules");
    }
    let (mut unreadable, mut ended) = (Vec::new(), Vec::new());
    let mut flagged = 0;
    for r in rules {
        let (hidden, over) = (r.readable == Some(false), r.state == sudo::State::Ended);
        if hidden {
            unreadable.push(format!("{}: servers cannot read it", r.name));
        }
        if over {
            ended.push(format!("{}: ended on {}", r.name, r.not_after.as_deref().unwrap_or("a past date")));
        }
        if hidden || over {
            flagged += 1;
        }
    }
    if flagged == 0 {
        return c.set(PASS, "No sudo rule has ended, or is closed to the servers");
    }
    let mut hints = Vec::new();
    if !unreadable.is_empty() {
        hints.push("SSSD reads rules as the server's computer account, so it never sees a rule that account may not read. Let Authenticated Users read it: for the rules in OU=SUDOers, the Sudo rules page offers this.");
    }
    if !ended.is_empty() {
        hints.push("Delete a rule that has ended, or give it a new end if it is still needed.");
    }
    list_sorted(c, vec![unreadable, ended])
        .fix(hints.join(" "))
        .set(WARN, format!("{} no effect", if flagged == 1 { "1 sudo rule has".to_string() } else { format!("{flagged} sudo rules have") }))
}

/// A forged ticket (golden ticket) made with krbtgt's key works until that
/// password changes. The domain's own krbtgt is RID 502; a read-only DC's
/// `krbtgt_…` accounts are not looked at.
async fn check_krbtgt_password(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("krbtgt_password", "Security", "krbtgt password age");
    let Some(sid) = &ctx.domain_sid else { return c.skipped("Could not read the domain's SID") };
    let entries = match search(conn, &ctx.base_dn, Scope::Subtree, &format!("(objectSid={sid}-502)"), vec!["pwdLastSet"]).await {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };
    let Some(e) = entries.first() else { return c.skipped("No krbtgt account found") };
    let set = int_ci(e, "pwdLastSet");
    if set <= 0 {
        return c.skipped("The krbtgt account's pwdLastSet could not be read");
    }
    judge_krbtgt(c, filetime_to_unix(set), now_unix())
}

const KRBTGT_DAYS: i64 = 365;

/// Only the date goes in the finding, not the age, so a finding hidden until
/// it changes stays hidden until the password changes.
fn judge_krbtgt(c: CheckResult, set_unix: i64, now: i64) -> CheckResult {
    let age = (now - set_unix).max(0) / 86_400;
    let (y, m, d) = civil_from_days(set_unix.div_euclid(86_400));
    let c = c.line(format!("Last changed on {y:04}-{m:02}-{d:02}"));
    if age > KRBTGT_DAYS {
        c.set(WARN, format!("The krbtgt password has not changed for over {KRBTGT_DAYS} days"))
            .fix("Until it changes, a ticket forged with a stolen copy of it keeps working. On the PDC emulator, check replication with `samba-tool drs showrepl`, run Samba's `chgkrbtgtpass` script (source4/scripting/devel/ in Samba's source), then `samba-tool drs replicate <other DC> <PDC> <domain DN>` for each other DC. Change it once: Samba keeps no previous krbtgt key, so changing it twice, as on Windows, only doubles the disruption. Tickets already issued stop working, so do it at a quiet time. Windows and winbind get new ones on their own; an open Linux session may need to sign in again or run kinit. The Health check guide has the steps.")
    } else {
        c.set(PASS, format!("Changed within the last {KRBTGT_DAYS} days"))
    }
}

/// The Guest account (RID 501) signs in with no password.
async fn check_guest_account(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("guest_account", "Security", "Guest account");
    let Some(sid) = &ctx.domain_sid else { return c.skipped("Could not read the domain's SID") };
    let entries = match search(conn, &ctx.base_dn, Scope::Subtree, &format!("(objectSid={sid}-501)"), vec!["sAMAccountName", "userAccountControl"]).await {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };
    judge_guest(c, entries.first().map(|e| (attr_ci(e, "sAMAccountName"), int_ci(e, "userAccountControl"))))
}

fn judge_guest(c: CheckResult, guest: Option<(String, i64)>) -> CheckResult {
    match guest {
        None => c.set(PASS, "The domain has no Guest account"),
        Some((name, uac)) if uac & UAC_DISABLED != 0 => c.set(PASS, format!("{name} is disabled")),
        Some((name, _)) => c
            .set(WARN, format!("The Guest account ({name}) is enabled"))
            .fix("Disable the Guest account on the Users page. Anyone could use it to sign in without a password."),
    }
}

/// Members of Pre-Windows 2000 Compatible Access (S-1-5-32-554) can read
/// most users and groups. Everyone or Anonymous Logon in it lets someone who
/// has not signed in read them too. Authenticated Users is the default.
///
/// Members are told apart by SID, never by name: Anonymous Logon can be a
/// foreign security principal named `CN=S-1-5-7`, or the object called
/// "Anonymous Logon" under WellKnown Security Principals in the configuration.
async fn check_pre_windows_2000(conn: &mut ldap3::Ldap, ctx: &Ctx) -> CheckResult {
    let c = CheckResult::new("pre_windows_2000", "Security", "Pre-Windows 2000 Compatible Access");
    let entries = match search(conn, &ctx.base_dn, Scope::Subtree, "(objectSid=S-1-5-32-554)", vec!["member"]).await {
        Ok(e) => e,
        Err(e) => return c.skipped(format!("Search failed: {}", e)),
    };
    let Some(group) = entries.first() else { return c.skipped("The group was not found") };
    let mut sids = Vec::new();
    let mut unread = 0;
    for dn in attrs_ci(group, "member") {
        match read_one(conn, &dn, vec!["objectSid"]).await.ok().as_ref().and_then(ldap::object_sid) {
            Some(sid) => sids.push(sid),
            None => unread += 1,
        }
    }
    judge_pre_windows_2000(c, &sids, unread)
}

/// Everyone (S-1-1-0) and Anonymous Logon (S-1-5-7), as foreign security
/// principals named by their SID.
const OPEN_TO_ALL: [(&str, &str); 2] = [("S-1-1-0", "Everyone"), ("S-1-5-7", "Anonymous Logon")];

/// `sids` are the members' SIDs; `unread` members' SIDs could not be read.
fn judge_pre_windows_2000(c: CheckResult, sids: &[String], unread: usize) -> CheckResult {
    let open: Vec<&str> = OPEN_TO_ALL
        .iter()
        .filter(|(sid, _)| sids.iter().any(|m| m.eq_ignore_ascii_case(sid)))
        .map(|(_, name)| *name)
        .collect();
    let mut c = c.line(plural(sids.len() + unread, "member", "members"));
    if unread > 0 {
        c = c.line(format!("EasyDC could not read the SID of {}", plural(unread, "member", "members")));
    }
    if open.is_empty() && unread > 0 {
        c.skipped("Could not tell whether Everyone or Anonymous Logon is a member")
    } else if open.is_empty() {
        c.set(PASS, "Neither Everyone nor Anonymous Logon is a member")
    } else {
        c.set(WARN, format!("{} in the group, so users and groups can be read without signing in", open.join(" and ")))
            .fix("Remove Everyone and Anonymous Logon from Pre-Windows 2000 Compatible Access, unless something very old still needs them. Authenticated Users can stay.")
    }
}

/// The server's own DC answered, or another was used for these checks.
fn judge_own_dc(server: &Server, fallback: Option<&crate::failover::Fallback>) -> CheckResult {
    let c = CheckResult::new("own_dc", "Domain", "The server's domain controller");
    let host = host_of(&server.ldap_url).unwrap_or_else(|| server.ldap_url.clone());
    match fallback {
        None => c.set(PASS, format!("{host} answered")),
        Some(f) => {
            let c = c.set(FAIL, format!("{host} is not answering, so these checks ran on {}", f.using));
            let c = if f.reason.is_empty() { c } else { c.line(f.reason.clone()) };
            c.fix(format!(
                "Check that {host} is on and Samba runs there: systemctl status samba-ad-dc. \
                 Until then, EasyDC uses {} for every page and change.",
                f.using
            ))
        }
    }
}

// ── Samba versions ────────────────────────────────────────────────────────────

/// Each DC's Samba version. Different builds of one series are shown, never
/// warned about: their numbers cannot show which has more fixes, since
/// distributions add fixes without changing them. Different series warn,
/// which is normal during an upgrade, so the warning can be hidden.
fn judge_samba_versions(versions: &[crate::samba_version::DcVersion]) -> CheckResult {
    use crate::samba_version as sv;
    let mut c = CheckResult::new("samba_versions", "Domain", "Samba versions");
    if versions.is_empty() {
        return c.skipped("No domain controllers found");
    }
    for v in versions {
        c = c.line(if v.note.is_empty() { format!("{}: {}", v.name, v.label) } else { format!("{}: {}. {}", v.name, v.label, v.note) });
    }
    let series = sv::series(versions);
    let unknown = versions.iter().filter(|v| v.series.is_empty()).count();
    let advice = format!("{} Samba's security releases: {}", sv::ADVICE, sv::SECURITY_PAGE);
    match series.as_slice() {
        [] => c.skipped("No DC gave its Samba version"),
        [_] if unknown == 0 && versions.len() == 1 => c.set(PASS, format!("Samba {}", versions[0].label)),
        [one] if unknown == 0 => c.set(PASS, format!("All {} DCs run Samba {one}", versions.len())),
        [one] => c.set(
            PASS,
            format!("The DCs that gave a version run Samba {one}; {} not known", plural(unknown, "DC is", "DCs are")),
        ),
        _ => c
            .set(WARN, format!("The DCs run different Samba series: {}", sv::by_series(versions)))
            .fix(format!(
                "This is normal while you upgrade the DCs one at a time: hide this until it changes. Otherwise bring \
                 them to one series. {advice}"
            )),
    }
}

// ── driver ────────────────────────────────────────────────────────────────────

/// Run the full battery against one server. Errors reaching the directory at
/// all are returned as `Err`; anything narrower shows up as a skipped check.
pub async fn run(server: &Server) -> LdapResult<HealthReport> {
    let started = std::time::Instant::now();
    let (mut conn, base_dn) = ldap::open(server).await?;
    let in_use = conn.fallback().map(str::to_string).or_else(|| host_of(&server.ldap_url)).unwrap_or_default();
    let fallback = conn
        .fallback()
        .and_then(|_| crate::failover::status(server.id, &host_of(&server.ldap_url).unwrap_or_default()));

    let config_dn = match read_one(&mut conn, "", vec!["configurationNamingContext"]).await {
        Ok(e) => {
            let v = attr_ci(&e, "configurationNamingContext");
            if v.is_empty() {
                format!("CN=Configuration,{}", base_dn)
            } else {
                v
            }
        }
        Err(_) => format!("CN=Configuration,{}", base_dn),
    };

    let dcs = load_dcs(&mut conn, &config_dn).await.unwrap_or_default();
    let (dns, dns_error) = match load_dns(&mut conn, &base_dn).await {
        Ok(m) => (m, None),
        Err(e) => (HashMap::new(), Some(e)),
    };

    let domain_sid = read_one(&mut conn, &base_dn, vec!["objectSid"]).await.ok().as_ref().and_then(ldap::object_sid);

    let ctx = Ctx {
        domain: base_dn_to_domain(&base_dn),
        base_dn: base_dn.clone(),
        config_dn,
        dcs,
        dns,
        dns_error,
        domain_sid,
    };

    let sudo = read_sudo(&mut conn, &base_dn).await;

    let checks = vec![
        judge_own_dc(server, fallback.as_ref()),
        check_clock_skew(&mut conn).await,
        check_dc_inventory(&ctx).await,
        judge_samba_versions(&crate::samba_version::read(server, &ctx.dcs).await),
        check_fsmo(&mut conn, &ctx).await,
        check_replication(server, &mut conn, &ctx).await,
        judge_sysvol(crate::sysvol::drift_report(server, &mut conn, &base_dn).await),
        check_dns_records(&ctx).await,
        check_functional_levels(&mut conn).await,
        check_ldaps(server, &ctx.dcs, &in_use).await,
        check_password_policy(&mut conn, &ctx).await,
        check_machine_account_quota(&mut conn, &ctx).await,
        check_anonymous_bind(&mut conn, &ctx).await,
        check_delegation(&mut conn, &ctx).await,
        check_privileged_groups(&mut conn, &ctx).await,
        check_no_preauth(&mut conn, &ctx).await,
        check_user_spns(&mut conn, &ctx).await,
        check_krbtgt_password(&mut conn, &ctx).await,
        check_guest_account(&mut conn, &ctx).await,
        check_pre_windows_2000(&mut conn, &ctx).await,
        check_sudo_access(&sudo),
        check_stale_computers(&mut conn, &ctx).await,
        check_password_hygiene(&mut conn, &ctx).await,
        check_sudo_no_effect(&sudo),
    ];

    Ok(HealthReport {
        domain: ctx.domain,
        base_dn,
        checks,
        pass_count: 0,
        warn_count: 0,
        fail_count: 0,
        skip_count: 0,
        hidden_count: 0,
        elapsed_ms: started.elapsed().as_millis(),
    }
    .tally())
}

#[cfg(test)]
mod hidden_tests {
    use super::*;

    fn row(check_id: &str, fingerprint: &str) -> HiddenRow {
        HiddenRow { check_id: check_id.into(), fingerprint: fingerprint.into(), reason: String::new(), hidden_by: "admin".into(), hidden_at: 1_764_028_800 }
    }

    fn report(checks: Vec<CheckResult>) -> HealthReport {
        HealthReport { domain: "d".into(), base_dn: "b".into(), checks, pass_count: 0, warn_count: 0, fail_count: 0, skip_count: 0, hidden_count: 0, elapsed_ms: 0 }.tally()
    }

    fn found(id: &'static str, status: &'static str, detail: &[&str]) -> CheckResult {
        let mut c = CheckResult::new(id, "Security", "A check");
        c.status = status;
        c.summary = "Something".into();
        c.detail = detail.iter().map(|d| d.to_string()).collect();
        c
    }

    #[test]
    fn every_check_can_be_named() {
        let source = include_str!("health.rs");
        let made = source.matches("CheckResult::new(\"").count();
        assert_eq!(made, CHECK_IDS.len(), "CHECK_IDS lists every check");
        for id in CHECK_IDS {
            assert!(source.contains(&format!("CheckResult::new(\"{id}\"")), "{id}");
        }
    }

    #[test]
    fn the_fingerprint_follows_what_was_found() {
        let a = fingerprint(WARN, "2 accounts", &["alice".into(), "bob".into()]);
        assert_eq!(a.len(), 32);
        assert_eq!(a, fingerprint(WARN, "2 accounts", &["alice".into(), "bob".into()]));
        assert_ne!(a, fingerprint(WARN, "3 accounts", &["alice".into(), "bob".into(), "eve".into()]));
        assert_ne!(a, fingerprint(FAIL, "2 accounts", &["alice".into(), "bob".into()]));
        // Lines cannot run together into the same text.
        assert_ne!(fingerprint(WARN, "x", &["a\nb".into()]), fingerprint(WARN, "x", &["a".into(), "b".into()]));
        // Stored in the database, so it must not change between versions.
        assert_eq!(fingerprint(PASS, "", &[]), "80e63813425d6eb0cfd7f751c1a1636e");
    }

    #[test]
    fn until_it_changes_and_always() {
        let first = report(vec![found("delegation", WARN, &["HOST1$"])]);
        let fp = first.checks[0].fingerprint.clone();

        let same = report(vec![found("delegation", WARN, &["HOST1$"])]).with_hidden(&[row("delegation", &fp)]);
        assert!(same.checks[0].hidden.as_ref().is_some_and(|h| h.until_changed && h.on == "2025-11-25"));
        assert_eq!((same.warn_count, same.hidden_count), (0, 1));

        let more = report(vec![found("delegation", WARN, &["HOST1$", "HOST2$"])]).with_hidden(&[row("delegation", &fp)]);
        assert!(more.checks[0].hidden.is_none(), "a new account brings it back");
        assert_eq!((more.warn_count, more.hidden_count), (1, 0));

        let always = report(vec![found("delegation", FAIL, &["HOST1$", "HOST2$"])]).with_hidden(&[row("delegation", "")]);
        assert!(always.checks[0].hidden.as_ref().is_some_and(|h| !h.until_changed));
        assert_eq!((always.fail_count, always.hidden_count), (0, 1));
    }

    #[test]
    fn only_warnings_and_failures_hide() {
        let r = report(vec![found("delegation", PASS, &[]), found("ldaps", SKIP, &[]), found("dns_srv", WARN, &[])]).with_hidden(&[row("delegation", ""), row("ldaps", ""), row("replication", "")]);
        assert!(r.checks.iter().all(|c| c.hidden.is_none()));
        assert_eq!((r.pass_count, r.skip_count, r.warn_count, r.hidden_count), (1, 1, 1, 0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sysvol(pdc_version: u32, other: Option<u32>, single: bool) -> crate::drift::Report {
        use crate::drift::*;
        use std::collections::HashMap;
        const G: &str = "31B2F340-016D-11D2-945F-00C04FB984F9";
        let held = |v: Option<u32>| {
            let gpos = v
                .map(|v| {
                    let mut c = Copy { version: Some(v), ..Default::default() };
                    c.add(Entry { path: "GPT.INI".into(), size: 23, folder: false });
                    HashMap::from([(G.to_string(), c)])
                })
                .unwrap_or_default();
            Holding::Read { gpos, scripts: None, no_policies: false }
        };
        let mut dcs = vec![DcHolding { name: "DC1".into(), holding: held(Some(pdc_version)) }];
        if !single {
            dcs.push(DcHolding { name: "DC2".into(), holding: held(other) });
        }
        let gpos = [DirectoryGpo { guid: G.into(), name: "Default Domain Policy".into(), version: 3, path: expected_path("lab.test", G) }];
        report("lab.test", "DC1", &gpos, &dcs)
    }

    #[test]
    fn sysvol_fails_when_a_dc_serves_another_copy() {
        let c = judge_sysvol(Ok(sysvol(3, Some(3), false)));
        assert_eq!((c.status, c.summary.as_str()), (PASS, "1 GPO, the same on both DCs"));

        let c = judge_sysvol(Ok(sysvol(3, None, false)));
        assert_eq!(c.status, FAIL);
        assert_eq!(c.detail, ["Default Domain Policy: missing on DC2"]);
        assert!(c.remediation.as_deref().unwrap().contains("from DC1, the PDC emulator"));

        let c = judge_sysvol(Ok(sysvol(3, Some(1), false)));
        assert_eq!((c.status, c.detail[0].as_str()), (FAIL, "Default Domain Policy: older on DC2"));

        // The PDC's GPT.INI disagrees with the directory: a note, so a warning.
        let c = judge_sysvol(Ok(sysvol(5, Some(5), false)));
        assert_eq!(c.status, WARN);
        assert!(c.detail[0].contains("The directory says version 3"), "{:?}", c.detail);

        let c = judge_sysvol(Ok(sysvol(3, None, true)));
        assert_eq!((c.status, c.summary.as_str()), (PASS, "One DC: 1 GPO, matching the directory"));

        let c = judge_sysvol(Err("no route".into()));
        assert_eq!(c.status, SKIP);
    }

    #[test]
    fn sysvol_warns_when_windows_cannot_read_a_gpos_permissions() {
        let mut r = sysvol(3, Some(3), false);
        r.gpos[0].windows_unreadable = vec!["DC1".into()];
        r.gpos[0].notes.push("Windows cannot read the permissions of its folder on DC1.".into());
        let c = judge_sysvol(Ok(r));
        assert_eq!(c.status, WARN);
        assert!(c.summary.starts_with("Windows cannot read"), "{}", c.summary);
        let fix = c.remediation.as_deref().unwrap();
        assert!(fix.contains("Repair permissions") && !fix.contains("rsync"), "{fix}");

        // With a copy missing as well: both hints.
        let mut r = sysvol(3, None, false);
        r.gpos[0].windows_unreadable = vec!["DC1".into()];
        let c = judge_sysvol(Ok(r));
        assert_eq!(c.status, FAIL);
        let fix = c.remediation.as_deref().unwrap();
        assert!(fix.contains("Repair permissions") && fix.contains("rsync"), "{fix}");
    }

    #[test]
    fn an_unreadable_dc_is_a_warning_never_a_pass() {
        use crate::drift::*;
        let mut r = sysvol(3, Some(3), false);
        r.dcs.push(DcRead { name: "DC3".into(), pdc: false, error: Some("port 445 unreachable".into()), note: None });
        let c = judge_sysvol(Ok(r));
        assert_eq!(c.status, WARN);
        assert_eq!(c.detail, ["DC3 could not be read: port 445 unreachable"]);
    }

    #[test]
    fn generalized_time_parses_to_unix() {
        // 2026-08-18T10:30:00Z
        assert_eq!(parse_generalized_time("20260818103000.0Z"), Some(1_787_049_000));
        // Trailing fraction and zone are optional.
        assert_eq!(
            parse_generalized_time("20260818103000"),
            parse_generalized_time("20260818103000.0Z")
        );
    }

    #[test]
    fn generalized_time_rejects_short_input() {
        assert_eq!(parse_generalized_time("2026"), None);
        assert_eq!(parse_generalized_time(""), None);
    }

    #[test]
    fn epoch_round_numbers() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11017);
    }

    #[test]
    fn filetime_epoch_matches_unix_epoch() {
        // 1970-01-01 in FILETIME ticks.
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);
    }

    #[test]
    fn guid_first_three_fields_are_little_endian() {
        let bytes: Vec<u8> = vec![
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22,
            0x33, 0x44,
        ];
        assert_eq!(
            format_guid(&bytes),
            "12345678-1234-5678-9abc-def011223344"
        );
    }

    #[test]
    fn guid_rejects_wrong_length() {
        assert_eq!(format_guid(&[0u8; 8]), "");
    }

    #[test]
    fn dn_parts_yields_rdn_values() {
        let dn = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=example,DC=com";
        let parts = dn_parts(dn);
        assert_eq!(parts[1], "DC1");
        assert_eq!(parts[3], "Default-First-Site-Name");
    }

    #[test]
    fn host_parsing_handles_schemes_and_ports() {
        assert_eq!(host_of("ldap://192.168.1.10").as_deref(), Some("192.168.1.10"));
        assert_eq!(host_of("ldaps://dc.example.com:636").as_deref(), Some("dc.example.com"));
        assert_eq!(host_of("ldap://[2001:db8::1]:389").as_deref(), Some("2001:db8::1"));
        assert_eq!(host_of("dc.example.com").as_deref(), Some("dc.example.com"));
        assert_eq!(host_of("ldap://"), None);
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn never_is_none_and_spans_convert() {
        assert_eq!(days(i64::MIN), None, "i64::MIN means never");
        assert_eq!(days(0), None, "unset is not a span either");
        // Samba's provisioning default: 42 days.
        assert_eq!(days(-36_288_000_000_000), Some(42));
        // 30 minutes of lockout.
        assert_eq!(minutes(-18_000_000_000), Some(30));
    }

    #[test]
    fn complexity_is_the_first_bit_of_pwd_properties() {
        // pwdProperties values as the directory stores them.
        let complexity_required = |props: i64| (props & PWD_COMPLEX) != 0;
        assert_eq!(PWD_COMPLEX, 1, "DOMAIN_PASSWORD_COMPLEX is bit 0");
        assert!(!complexity_required(0), "0 = complexity off");
        assert!(complexity_required(1), "1 = complexity required");
        // Other flags set without bit 0 still mean complexity off, and with
        // it, on.
        assert!(!complexity_required(0x10));
        assert!(complexity_required(0x11));
    }
}

#[cfg(test)]
mod password_tests {
    use super::*;
    use crate::remediate::PasswordFlagScan;
    use std::collections::HashMap;

    fn cert(name: &str, in_use: bool, dates: Result<(i64, i64), &str>) -> CertRead {
        CertRead {
            name: name.into(),
            host: format!("{}.lab.test", name.to_lowercase()),
            in_use,
            dates: dates
                .map(|(not_before, not_after)| crate::certificate::Dates { not_before, not_after })
                .map_err(String::from),
        }
    }

    fn ldaps(reads: &[CertRead]) -> CheckResult {
        judge_ldaps(reads, 636, 1_800_000_000, CheckResult::new(CHECK_IDS[8], "Security", "LDAPS"))
    }

    #[test]
    fn one_dcs_certificate_dates() {
        let (now, day) = (1_800_000_000, 86_400);
        let one = |not_before: i64, not_after: i64| ldaps(&[cert("DC1", true, Ok((not_before, not_after)))]);
        let good = one(now - day, now + 90 * day);
        assert_eq!((good.status, good.summary.as_str()), (PASS, "LDAPS reachable, certificate valid for 90 days"));
        assert_eq!(good.detail[0], "Certificate valid from 2027-01-14 08:00 UTC to 2027-04-15 08:00 UTC");

        let soon = one(now - day, now + 10 * day);
        assert_eq!((soon.status, soon.summary.as_str()), (WARN, "Certificate expires in 10 days"));
        let hours = one(now - day, now + 3600);
        assert_eq!((hours.status, hours.summary.as_str()), (WARN, "Certificate expires in 0 days"), "not expired yet");

        let gone = one(now - 400 * day, now - day);
        assert_eq!((gone.status, gone.summary.as_str()), (FAIL, "Certificate expired on 2027-01-14 08:00 UTC"));
        let early = one(now + 2 * day, now + 400 * day);
        assert_eq!((early.status, early.summary.as_str()), (FAIL, "Certificate is not valid until 2027-01-17 08:00 UTC"));
        assert!(early.remediation.as_deref().unwrap_or_default().contains("timedatectl"));
    }

    #[test]
    fn every_dcs_certificate_is_judged() {
        let (now, day) = (1_800_000_000, 86_400);
        let fine = Ok((now - day, now + 300 * day));

        let all = ldaps(&[cert("DC1", true, fine), cert("DC2", false, Ok((now - day, now + 200 * day)))]);
        assert_eq!(all.status, PASS);
        assert_eq!(all.summary, "LDAPS reachable on 2 DCs; the first certificate to expire has 200 days left");
        assert_eq!(all.detail[1], "DC2: valid from 2027-01-14 08:00 UTC to 2027-08-03 08:00 UTC");

        let other = ldaps(&[cert("DC1", true, fine), cert("DC2", false, Ok((now - 700 * day, now - 5 * day)))]);
        assert_eq!((other.status, other.summary.as_str()), (FAIL, "DC2's certificate expired on 2027-01-10 08:00 UTC"));

        let two = ldaps(&[cert("DC1", true, Ok((now - day, now + 7 * day))), cert("DC2", false, Ok((now - day, now + 20 * day)))]);
        assert_eq!(two.status, WARN);
        assert_eq!(two.summary, "DC1's certificate expires in 7 days; DC2's certificate expires in 20 days");

        // A DC that is down is named, and the DC checks report it.
        let down = ldaps(&[cert("DC1", true, fine), cert("DC2", false, Err("port 636 unreachable: timed out"))]);
        assert_eq!(down.status, PASS);
        assert!(down.summary.ends_with("; 1 DC not read"), "{}", down.summary);
        assert!(down.detail[1].starts_with("DC2: not read: port 636 unreachable"), "{:?}", down.detail);

        // The DC EasyDC uses has no LDAPS: that is a failure, as before.
        let none = ldaps(&[cert("DC1", true, Err("TLS handshake failed: wrong version number")), cert("DC2", false, fine)]);
        assert_eq!(none.status, FAIL);
        assert!(none.summary.starts_with("LDAPS not available on dc1.lab.test: TLS handshake failed"), "{}", none.summary);
    }

    #[test]
    fn ldaps_is_read_on_the_urls_port() {
        assert_eq!(ldaps_port("ldaps://dc1.lab.test"), 636);
        assert_eq!(ldaps_port("ldaps://dc1.lab.test:3269"), 3269);
        assert_eq!(ldaps_port("LDAPS://[fd00::5]:1636/"), 1636);
        assert_eq!(ldaps_port("ldap://dc1.lab.test:389"), 636, "ldap:// is not LDAPS: Samba serves that on 636");
    }

    #[tokio::test]
    async fn the_certificates_are_read_from_each_dc() {
        use crate::certificate::tests::{certificate, tls_server};
        let (now, day) = (crate::db::unix_now(), 86_400);
        let (c, k) = certificate("dc1", now - day, now + 100 * day);
        let port = tls_server(c, k);
        let dc = |name: &str, host: &str| DcInfo {
            name: name.into(),
            site: "Default-First-Site-Name".into(),
            dns_host_name: host.into(),
            guid: String::new(),
        };
        let reads = read_certificates(&[dc("DC1", "127.0.0.1"), dc("DC2", "")], "127.0.0.1", port).await;
        assert_eq!(reads.len(), 2, "the DC in use is one of them: {reads:?}");
        assert!(reads[0].in_use);
        assert_eq!(reads[0].dates.as_ref().unwrap().days_left(now), 100);
        assert_eq!(reads[1].dates.as_ref().unwrap_err(), "it has no DNS name");

        // Without the DCs' list, the DC in use is still read.
        let alone = read_certificates(&[], "127.0.0.1", port).await;
        assert_eq!((alone.len(), alone[0].in_use), (1, true));
    }

    #[test]
    fn samba_versions() {
        use crate::samba_version::DcVersion;
        let v = |name: &str, version: &str| DcVersion::from_root(name, "Samba Team (https://www.samba.org)", version);

        let one = judge_samba_versions(&[v("DC1", "4.19.5-Ubuntu")]);
        assert_eq!((one.status, one.summary.as_str()), (PASS, "Samba 4.19.5-Ubuntu"));

        let builds = judge_samba_versions(&[v("DC1", "4.19.5-Ubuntu"), v("DC2", "4.19.6")]);
        assert_eq!((builds.status, builds.summary.as_str()), (PASS, "All 2 DCs run Samba 4.19"));
        assert_eq!(builds.detail, ["DC1: 4.19.5-Ubuntu", "DC2: 4.19.6"], "both builds are shown");

        let mixed = judge_samba_versions(&[v("DC1", "4.19.5-Ubuntu"), v("DC2", "4.23.6")]);
        assert_eq!((mixed.status, mixed.summary.as_str()), (WARN, "The DCs run different Samba series: 4.19 on DC1, 4.23 on DC2"));
        assert!(mixed.remediation.unwrap().contains("security.html"));

        // An unknown DC is not counted as matching.
        let down = DcVersion::from_root("DC2", "", "");
        let partly = judge_samba_versions(&[v("DC1", "4.19.5-Ubuntu"), down.clone()]);
        assert_eq!(partly.status, PASS);
        assert_eq!(partly.summary, "The DCs that gave a version run Samba 4.19; 1 DC is not known");
        assert!(partly.detail[1].starts_with("DC2: unknown. It gives no version"));

        assert_eq!(judge_samba_versions(&[down]).status, SKIP);
    }

    #[test]
    fn the_servers_own_dc() {
        let server = Server {
            id: 1,
            name: "LAB".into(),
            ldap_url: "ldaps://dc1.lab.test:636".into(),
            bind_dn: "CN=Administrator,CN=Users,DC=lab,DC=test".into(),
            bind_password: "x".into(),
            skip_tls: false,
        };
        let c = judge_own_dc(&server, None);
        assert_eq!((c.status, c.summary.as_str()), (PASS, "dc1.lab.test answered"));

        let f = crate::failover::Fallback {
            down: "dc1.lab.test".into(),
            using: "dc2.lab.test".into(),
            reason: "Connection failed: dc1.lab.test turned the connection away on port 636.".into(),
        };
        let c = judge_own_dc(&server, Some(&f));
        assert_eq!(c.status, FAIL);
        assert_eq!(c.summary, "dc1.lab.test is not answering, so these checks ran on dc2.lab.test");
        assert!(c.detail[0].contains("turned the connection away"));
    }

    fn check(id: &'static str) -> CheckResult {
        CheckResult::new(id, "Security", "A check")
    }

    /// A policy with nothing to warn about, whose passwords never expire,
    /// with `changes` made to it.
    fn policy(changes: &[(&str, &str)]) -> CheckResult {
        let mut attrs: HashMap<String, Vec<String>> = [
            ("minPwdLength", "12"),
            ("pwdProperties", "1"),
            ("pwdHistoryLength", "24"),
            ("maxPwdAge", "0"),
            ("lockoutThreshold", "5"),
            ("lockoutDuration", "-18000000000"),
        ]
        .iter()
        .chain(changes)
        .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
        .collect();
        attrs.retain(|_, v| v != &[""]);
        let entry = SearchEntry { dn: "DC=example,DC=test".into(), attrs, bin_attrs: HashMap::new() };
        judge_password_policy(check("password_policy"), &entry)
    }

    #[test]
    fn passwords_that_never_expire_are_no_warning() {
        for never in ["0", "-9223372036854775808", ""] {
            let c = policy(&[("maxPwdAge", never)]);
            assert_eq!(c.status, PASS, "maxPwdAge {never:?}: {}", c.summary);
            assert!(c.detail.iter().any(|l| l == "Maximum age: passwords never expire"), "still shown");
        }
        let weak = policy(&[("lockoutThreshold", "0")]);
        assert_eq!(weak.summary, "Weaker than Samba's defaults: no lockout", "nothing about expiry");
    }

    #[test]
    fn a_weak_policy_is_still_reported() {
        for (key, value, said) in [
            ("pwdProperties", "0", "complexity off"),
            ("lockoutThreshold", "0", "no lockout"),
            ("pwdHistoryLength", "0", "no history"),
            ("minPwdLength", "6", "short minimum length"),
        ] {
            let c = policy(&[(key, value)]);
            assert_eq!(c.status, WARN, "{said}");
            assert!(c.summary.contains(said), "{}", c.summary);
        }
        assert_eq!(policy(&[("minPwdLength", "0")]).status, FAIL);
    }

    #[test]
    fn only_a_password_that_is_not_required_is_reported() {
        let mut scan = PasswordFlagScan { enabled: 3, not_required: Vec::new(), must_change: 1 };
        assert_eq!(judge_password_flags(check("password_hygiene"), &scan).status, PASS);
        scan.not_required.push(crate::remediate::flagged_for_tests("alice"));
        let c = judge_password_flags(check("password_hygiene"), &scan);
        assert_eq!(c.status, FAIL);
        assert!(c.detail.iter().any(|l| l == "Password not required: alice"));
    }

    fn found(name: &str, admin: Option<&str>) -> Found {
        Found { name: name.into(), admin: admin.map(Into::into) }
    }

    #[test]
    fn accounts_without_preauth_warn_and_an_admin_fails() {
        assert_eq!(judge_no_preauth(check("no_preauth"), &[], true).status, PASS);

        let c = judge_no_preauth(check("no_preauth"), &[found("legacy", None)], true);
        assert_eq!((c.status, c.summary.as_str()), (WARN, "1 account without Kerberos pre-authentication"));
        assert_eq!(c.detail, ["legacy"]);

        let c = judge_no_preauth(check("no_preauth"), &[found("ops", Some("is in Domain Admins")), found("legacy", None)], true);
        assert_eq!(c.status, FAIL);
        assert_eq!(c.summary, "2 accounts without Kerberos pre-authentication, 1 of them an admin");
        assert_eq!(c.detail[0], "ops (is in Domain Admins)");
    }

    #[test]
    fn user_spns_warn_and_an_admin_fails() {
        assert_eq!(judge_user_spns(check("user_spns"), &[], true).status, PASS);
        assert_eq!(judge_user_spns(check("user_spns"), &[found("svc-sql", None)], true).status, WARN);
        let c = judge_user_spns(check("user_spns"), &[found("Administrator", Some("is the domain's built-in Administrator account"))], true);
        assert_eq!(c.status, FAIL);

        let c = judge_user_spns(check("user_spns"), &[found("svc-sql", None)], false);
        assert!(c.detail.iter().any(|l| l.contains("could not tell")), "{:?}", c.detail);
    }

    #[test]
    fn a_long_list_is_cut_short() {
        let many: Vec<Found> = (0..20).map(|i| found(&format!("svc{i:02}"), None)).collect();
        let c = judge_user_spns(check("user_spns"), &many, true);
        assert_eq!(c.detail.len(), LISTED + 1);
        assert_eq!(c.detail.last().unwrap(), "… and 5 more");
    }

    #[test]
    fn an_old_krbtgt_password_warns_and_the_finding_stays_the_same() {
        let set = days_from_civil(2024, 3, 1) * 86_400;
        let fresh = judge_krbtgt(check("krbtgt_password"), set, set + 30 * 86_400);
        assert_eq!(fresh.status, PASS);
        assert_eq!(fresh.detail, ["Last changed on 2024-03-01"]);

        let old = judge_krbtgt(check("krbtgt_password"), set, set + 400 * 86_400);
        let older = judge_krbtgt(check("krbtgt_password"), set, set + 401 * 86_400);
        assert_eq!(old.status, WARN);
        assert_eq!((old.summary.as_str(), &old.detail), (older.summary.as_str(), &older.detail), "a day later, the same finding");
        let fix = old.remediation.unwrap();
        assert!(fix.contains("chgkrbtgtpass") && fix.contains("Change it once"), "Samba's procedure, not Windows's: {fix}");
    }

    fn sudo_rule(name: &str, users: &[&str], commands: &[&str]) -> sudo::Rule {
        let all = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        sudo::Rule {
            dn: format!("CN={name},OU=SUDOers,DC=lab,DC=test"),
            name: name.into(),
            description: String::new(),
            users: all(users),
            hosts: all(&["ALL"]),
            commands: all(commands),
            run_as_users: vec![],
            run_as_groups: vec![],
            options: vec![],
            no_password: false,
            order: None,
            not_before: None,
            not_after: None,
            not_before_input: String::new(),
            not_after_input: String::new(),
            state: sudo::State::Active,
            elsewhere: None,
            readable: Some(true),
            changed_unix: 0,
        }
    }

    fn known(value: &str, found: bool, big: bool, disabled: bool) -> sudo::Named {
        sudo::Named { value: value.into(), found, big, disabled }
    }

    #[test]
    fn sudo_rules_are_judged_by_who_they_name() {
        let named = [
            known("%domain users", true, true, false),
            known("%ops", true, false, false),
            known("bob", true, false, true),
            known("gone", false, false, false),
        ];
        let judge = |rules: &[sudo::Rule]| judge_sudo_access(check("sudo_access"), rules, &named);
        assert_eq!(judge(&[]).status, PASS);
        assert_eq!(judge(&[sudo_rule("ops", &["%ops"], &["ALL"])]).status, PASS, "a small group may have every command");
        assert_eq!(judge(&[sudo_rule("uptime", &["%Domain Users"], &["/usr/bin/uptime"])]).status, PASS, "a big group may have one command");

        let c = judge(&[
            sudo_rule("a", &["%Domain Users", "ALL"], &["ALL"]),
            sudo_rule("b", &["LAB\\bob", "gone"], &["/usr/bin/id"]),
            sudo_rule("c", &["%ops", "!gone", "!bob"], &["/usr/bin/id"]),
        ]);
        assert_eq!((c.status, c.summary.as_str()), (WARN, "3 sudo rules to look at"));
        assert_eq!(c.detail, [
            "a: every command for %domain users, everyone (ALL), on every server",
            "b: names bob, a disabled account",
            "b: names the user gone, which is not in the directory",
            "c: leaves out the user gone, which is not in the directory",
        ]);

        // Samba gives the values in any order, and the finding stays the same.
        let turned = judge(&[
            sudo_rule("c", &["!bob", "!gone", "%ops"], &["/usr/bin/id"]),
            sudo_rule("b", &["gone", "LAB\\bob"], &["/usr/bin/id"]),
            sudo_rule("a", &["ALL", "%Domain Users"], &["ALL"]),
        ]);
        assert_eq!(turned.detail, c.detail);

        let mut ended = sudo_rule("old", &["ALL", "gone"], &["ALL"]);
        ended.state = sudo::State::Ended;
        assert_eq!(judge(&[ended]).status, PASS, "an ended rule lets no one in");
    }

    #[test]
    fn sudo_rules_that_ended_or_cannot_be_read_do_nothing() {
        let judge = |rules: &[sudo::Rule]| judge_sudo_no_effect(check("sudo_no_effect"), rules);
        let fine = sudo_rule("fine", &["ann"], &["ALL"]);
        let mut unknown = fine.clone();
        unknown.readable = None;
        let mut off = sudo_rule("off", &[], &["ALL"]);
        off.state = sudo::State::TurnedOff;
        assert_eq!(judge(&[fine.clone(), unknown, off]).status, PASS, "turned off on purpose, or not known, is no finding");

        let mut both = sudo_rule("old", &["ann"], &["ALL"]);
        both.state = sudo::State::Ended;
        both.not_after = Some("2026-12-10 00:00 UTC".into());
        both.readable = Some(false);
        let c = judge(&[fine, both]);
        assert_eq!((c.status, c.summary.as_str()), (WARN, "1 sudo rule has no effect"));
        assert_eq!(c.detail, ["old: servers cannot read it", "old: ended on 2026-12-10 00:00 UTC"]);
    }

    #[test]
    fn only_names_the_directory_can_answer_for_are_looked_up() {
        let mut ended = sudo_rule("old", &["eve"], &["ALL"]);
        ended.state = sudo::State::Ended;
        let rules = [sudo_rule("a", &["ALL", "#1000", "%#100", "+admins", "!Bob", "%:Ops"], &["ALL"]), sudo_rule("b", &["bob@lab.test", "%ops"], &["ALL"]), ended];
        assert_eq!(sudo::names_in(&rules), ["%ops", "bob"]);
    }

    #[test]
    fn only_an_enabled_guest_warns() {
        assert_eq!(judge_guest(check("guest_account"), None).status, PASS);
        assert_eq!(judge_guest(check("guest_account"), Some(("Guest".into(), 0x222))).status, PASS);
        let c = judge_guest(check("guest_account"), Some(("Visitor".into(), 0x220)));
        assert_eq!((c.status, c.summary.as_str()), (WARN, "The Guest account (Visitor) is enabled"));
    }

    #[test]
    fn everyone_or_anonymous_in_pre_windows_2000_warns() {
        let sids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let judge = |v: &[&str], unread| judge_pre_windows_2000(check("pre_windows_2000"), &sids(v), unread);
        assert_eq!(judge(&["S-1-5-11"], 0).status, PASS, "Authenticated Users is the default");
        assert_eq!(judge(&[], 0).status, PASS);

        let c = judge(&["S-1-5-11", "S-1-5-7"], 0);
        assert_eq!(c.status, WARN);
        assert!(c.summary.starts_with("Anonymous Logon in the group"), "{}", c.summary);
        assert_eq!(c.detail, ["2 members"]);

        let c = judge(&["S-1-1-0", "S-1-5-7"], 0);
        assert!(c.summary.starts_with("Everyone and Anonymous Logon in the group"), "{}", c.summary);

        let c = judge(&["S-1-5-11"], 1);
        assert_eq!(c.status, SKIP, "a member it cannot read could be either");
        assert_eq!(c.detail, ["2 members", "EasyDC could not read the SID of 1 member"]);
        assert_eq!(judge(&["S-1-5-7"], 1).status, WARN, "what it did read is still reported");
    }
}
