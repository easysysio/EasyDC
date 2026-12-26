//! Whether every DC's SYSVOL holds the same GPOs.
//!
//! Samba does not replicate SYSVOL: a GPO's folder is written on one DC, and
//! reaches the others only through whatever the admin runs to copy it. Until
//! then, clients that ask another DC get the old settings, or none. This
//! compares what each DC holds, with the PDC emulator's copy as the
//! reference, since GPMC edits there by default. It only reads: the admin's
//! own sync fixes what it finds.
//!
//! The reading is in [`crate::sysvol`]; this file only judges what was read,
//! so the rules can be tested without a DC.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

/// One file or folder inside a GPO's folder.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Inside the GPO's folder, as the DC spells it: `Machine/Registry.pol`.
    pub path: String,
    pub size: u64,
    pub folder: bool,
}

/// A folder as one DC holds it: a GPO's, or `scripts`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Copy {
    /// From `GPT.INI`; `None` when it is missing or says no version.
    pub version: Option<u32>,
    /// By lowercased path: Windows names ignore case, and so do clients.
    pub entries: BTreeMap<String, Entry>,
    /// Windows cannot read the permissions of the folder itself: see
    /// [`crate::sd::Descriptor::windows_rejects`].
    pub windows_unreadable: bool,
    /// EasyDC could not read those permissions, so it cannot tell.
    pub permissions_unread: bool,
}

impl Copy {
    pub fn add(&mut self, entry: Entry) {
        self.entries.insert(entry.path.to_lowercase(), entry);
    }
}

/// What one DC's sysvol share holds, or why it could not be read.
#[derive(Debug, Clone)]
pub enum Holding {
    Unreadable(String),
    Read {
        /// GPO folders by GUID in capitals, without braces.
        gpos: HashMap<String, Copy>,
        /// The `scripts` folder, which holds logon scripts.
        scripts: Option<Copy>,
        /// The share has no `Policies` folder: SYSVOL was never copied here.
        no_policies: bool,
    },
}

/// A DC, as the scan found it.
#[derive(Debug, Clone)]
pub struct DcHolding {
    pub name: String,
    pub holding: Holding,
}

/// A GPO as the directory has it.
#[derive(Debug, Clone)]
pub struct DirectoryGpo {
    /// In capitals, without braces.
    pub guid: String,
    pub name: String,
    pub version: u32,
    /// `gPCFileSysPath`.
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    InSync,
    /// The DC could not be read, so nothing is known: never "in sync".
    Unknown,
    /// The same files, but other owners or access lists: found only by the
    /// full comparison.
    Permissions,
    Newer,
    Older,
    Different,
    Missing,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::InSync => "In sync",
            State::Unknown => "Unknown",
            State::Permissions => "Other permissions",
            State::Newer => "Newer",
            State::Older => "Older",
            State::Different => "Different",
            State::Missing => "Missing",
        }
    }

    /// A difference a client can be served.
    pub fn is_drift(self) -> bool {
        !matches!(self, State::InSync | State::Unknown)
    }
}

/// One GPO, or the scripts folder, on one DC.
#[derive(Debug, Clone, Serialize)]
pub struct Cell {
    pub dc: String,
    pub state: State,
    pub label: &'static str,
    /// What differs, or why it is unknown. Empty when in sync.
    pub detail: String,
    /// The copy the others are compared with.
    pub reference: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GpoDrift {
    pub guid: String,
    pub name: String,
    pub version: u32,
    /// Problems with the GPO itself rather than one DC's copy.
    pub notes: Vec<String>,
    pub cells: Vec<Cell>,
    /// The worst state among the DCs, for a list's status column.
    pub state: State,
    pub label: &'static str,
    /// It holds sudo rules for Linux computers (`samba-tool gpo manage
    /// sudoers`): a rule removed on one DC still grants root through another.
    pub sudo: bool,
    /// The DCs whose copy has permissions Windows cannot read, which
    /// "Repair permissions" rewrites.
    pub windows_unreadable: Vec<String>,
}

/// Where Samba keeps a GPO's sudo rules, lowercased.
const SUDO_FOLDER: &str = "machine/vgp/vtla/sudo/";

/// A GPO folder in a DC's SYSVOL with no GPO in the directory.
#[derive(Debug, Clone, Serialize)]
pub struct Orphan {
    pub dc: String,
    pub folder: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DcRead {
    pub name: String,
    pub pdc: bool,
    /// Why it could not be read.
    pub error: Option<String>,
    /// Read, but with something to say about the whole DC.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub pdc: String,
    pub dcs: Vec<DcRead>,
    pub gpos: Vec<GpoDrift>,
    pub scripts: Vec<Cell>,
    pub orphans: Vec<Orphan>,
}

impl Report {
    /// GPOs with a difference on at least one DC.
    pub fn drifted(&self) -> impl Iterator<Item = &GpoDrift> {
        self.gpos.iter().filter(|g| g.state.is_drift() || !g.notes.is_empty())
    }

    pub fn unread(&self) -> impl Iterator<Item = &DcRead> {
        self.dcs.iter().filter(|d| d.error.is_some())
    }
}

/// "version 5 (computer 3, user 2)": the high 16 bits count the user half's
/// edits, the low 16 the computer half's.
pub fn describe_version(v: u32) -> String {
    format!("version {v} (computer {}, user {})", v & 0xffff, v >> 16)
}

/// The `Version=` line of a `GPT.INI`.
pub fn gpt_ini_version(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        key.trim().eq_ignore_ascii_case("version").then(|| value.trim().parse().ok())?
    })
}

/// The path a GPO's object should name for its folder.
pub fn expected_path(realm: &str, guid: &str) -> String {
    format!("\\\\{realm}\\SysVol\\{realm}\\Policies\\{{{guid}}}")
}

/// How `copy` stands against `reference`, the copy on `reference_dc`.
pub fn compare(copy: &Copy, reference: &Copy, reference_dc: &str) -> (State, String) {
    if let (Some(v), Some(r)) = (copy.version, reference.version)
        && v != r
    {
        let (vm, vu, rm, ru) = (v & 0xffff, v >> 16, r & 0xffff, r >> 16);
        let state = if vm <= rm && vu <= ru {
            State::Older
        } else if vm >= rm && vu >= ru {
            State::Newer
        } else {
            State::Different
        };
        return (state, format!("{}; {reference_dc} has {}.", capitalize(&describe_version(v)), describe_version(r)));
    }
    if copy.version.is_none() && reference.version.is_some() {
        return (State::Different, format!("Its GPT.INI is missing or names no version; {reference_dc} has {}.", describe_version(reference.version.unwrap_or(0))));
    }
    let mut differences = Vec::new();
    for (key, want) in &reference.entries {
        match copy.entries.get(key) {
            None => differences.push(format!("{} is missing", want.path)),
            Some(have) if !want.folder && (have.folder || have.size != want.size) => {
                differences.push(format!("{} has {} bytes, {} on {reference_dc}", want.path, have.size, want.size));
            }
            Some(_) => {}
        }
    }
    for (key, have) in &copy.entries {
        if !reference.entries.contains_key(key) {
            differences.push(format!("{} is not on {reference_dc}", have.path));
        }
    }
    if differences.is_empty() {
        return (State::InSync, String::new());
    }
    let more = differences.len().saturating_sub(5);
    differences.truncate(5);
    let mut detail = format!("The same version, other files: {}", differences.join("; "));
    if more > 0 {
        detail.push_str(&format!("; and {more} more"));
    }
    detail.push('.');
    (State::Different, detail)
}

/// "DC1", "DC1 and DC2", "DC1, DC2 and DC3".
fn and_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// The copy the others are compared with, and its DC: the PDC emulator's if
/// it has one; otherwise one with the version the directory names (or, with
/// none, the highest version), from the DC that comes first by name.
fn pick_reference<'a>(copies: &[(&'a str, &'a Copy)], pdc: &str, directory_version: Option<u32>) -> Option<(&'a str, &'a Copy)> {
    if let Some(found) = copies.iter().find(|(dc, _)| dc.eq_ignore_ascii_case(pdc)) {
        return Some(*found);
    }
    let mut sorted: Vec<_> = copies.to_vec();
    sorted.sort_by_key(|(dc, _)| dc.to_lowercase());
    if let Some(v) = directory_version
        && let Some(found) = sorted.iter().find(|(_, c)| c.version == Some(v))
    {
        return Some(*found);
    }
    // The first of the highest: max_by_key would take the last.
    sorted.iter().fold(None, |best: Option<(&str, &Copy)>, &(dc, c)| match best {
        Some(b) if b.1.version >= c.version => Some(b),
        _ => Some((dc, c)),
    })
}

/// One row: a folder on every DC, against the reference copy. A folder that
/// is not `required` (the scripts folder) may be absent everywhere.
fn judge(
    dcs: &[DcHolding],
    pdc: &str,
    directory_version: Option<u32>,
    required: bool,
    copy_on: impl Fn(&HashMap<String, Copy>, &Option<Copy>) -> Option<Copy>,
) -> (Vec<Cell>, Option<(String, Copy)>) {
    let copies: Vec<(String, Option<Copy>)> = dcs
        .iter()
        .filter_map(|d| match &d.holding {
            Holding::Read { gpos, scripts, .. } => Some((d.name.clone(), copy_on(gpos, scripts))),
            Holding::Unreadable(_) => None,
        })
        .collect();
    let present: Vec<(&str, &Copy)> = copies.iter().filter_map(|(dc, c)| c.as_ref().map(|c| (dc.as_str(), c))).collect();
    let reference = pick_reference(&present, pdc, directory_version).map(|(dc, c)| (dc.to_string(), c.clone()));
    let cells = dcs
        .iter()
        .map(|d| {
            let (state, detail, is_reference) = match &d.holding {
                Holding::Unreadable(why) => (State::Unknown, why.clone(), false),
                Holding::Read { gpos, scripts, .. } => match (copy_on(gpos, scripts), &reference) {
                    (None, None) if !required => (State::InSync, String::new(), false),
                    (None, _) => (State::Missing, "The folder is not in this DC's SYSVOL.".to_string(), false),
                    (Some(_), Some((ref_dc, _))) if ref_dc == &d.name => (State::InSync, String::new(), true),
                    (Some(copy), Some((ref_dc, ref_copy))) => {
                        let (state, detail) = compare(&copy, ref_copy, ref_dc);
                        (state, detail, false)
                    }
                    (Some(_), None) => (State::InSync, String::new(), false),
                },
            };
            Cell { dc: d.name.clone(), state, label: state.label(), detail, reference: is_reference }
        })
        .collect();
    (cells, reference)
}

/// Judge what the DCs hold against the directory's GPOs.
pub fn report(realm: &str, pdc: &str, gpos: &[DirectoryGpo], dcs: &[DcHolding]) -> Report {
    let mut out = Vec::new();
    for gpo in gpos {
        let (cells, reference) = judge(dcs, pdc, Some(gpo.version), true, |g, _| g.get(&gpo.guid).cloned());
        let mut notes = Vec::new();
        let expected = expected_path(realm, &gpo.guid);
        if !gpo.path.eq_ignore_ascii_case(&expected) {
            notes.push(format!(
                "The GPO names its folder as {}, not {expected}. EasyDC reads the folder named by the GPO's GUID, and never follows the stored path.",
                if gpo.path.is_empty() { "nothing".to_string() } else { gpo.path.clone() }
            ));
        }
        if let Some((dc, copy)) = &reference {
            match copy.version {
                Some(v) if v != gpo.version => notes.push(format!(
                    "The directory says {}, but GPT.INI on {dc} says {}. Clients compare the two, and GPMC reports the GPO as inconsistent.",
                    describe_version(gpo.version),
                    describe_version(v)
                )),
                _ => {}
            }
        }
        let dcs_where = |what: fn(&Copy) -> bool| -> Vec<String> {
            dcs.iter()
                .filter(|d| matches!(&d.holding, Holding::Read { gpos, .. } if gpos.get(&gpo.guid).is_some_and(what)))
                .map(|d| d.name.clone())
                .collect()
        };
        let windows_unreadable = dcs_where(|c| c.windows_unreadable);
        let unread = dcs_where(|c| c.permissions_unread);
        if !unread.is_empty() {
            notes.push(format!(
                "EasyDC could not read the permissions of its folder on {}, so it cannot tell whether Windows can. The account EasyDC signs in with may not be allowed to.",
                and_list(&unread)
            ));
        }
        if !windows_unreadable.is_empty() {
            notes.push(format!(
                "Windows cannot read the permissions of its folder on {}: they hold an entry in a form Windows refuses, as EasyDC 0.6.0 to 0.7.3 wrote them. \
                 Clients still apply the GPO, but GPMC, icacls and Get-Acl fail with error 58. Repair permissions rewrites them, without changing who has which rights.",
                and_list(&windows_unreadable)
            ));
        }
        let state = cells.iter().map(|c| c.state).max().unwrap_or(State::Unknown);
        let sudo = dcs.iter().any(|d| match &d.holding {
            Holding::Read { gpos, .. } => gpos.get(&gpo.guid).is_some_and(|c| c.entries.keys().any(|k| k.starts_with(SUDO_FOLDER))),
            Holding::Unreadable(_) => false,
        });
        out.push(GpoDrift {
            guid: gpo.guid.clone(),
            name: gpo.name.clone(),
            version: gpo.version,
            notes,
            cells,
            state,
            label: state.label(),
            sudo,
            windows_unreadable,
        });
    }
    // The worst first, and among drifted GPOs, those with sudo rules.
    out.sort_by(|a, b| {
        b.state
            .cmp(&a.state)
            .then_with(|| (b.sudo && b.state.is_drift()).cmp(&(a.sudo && a.state.is_drift())))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let (scripts, _) = judge(dcs, pdc, None, false, |_, s| s.clone());
    let known: std::collections::HashSet<&str> = gpos.iter().map(|g| g.guid.as_str()).collect();
    let mut orphans = Vec::new();
    for d in dcs {
        if let Holding::Read { gpos: held, .. } = &d.holding {
            let mut extra: Vec<&String> = held.keys().filter(|g| !known.contains(g.as_str())).collect();
            extra.sort();
            orphans.extend(extra.into_iter().map(|g| Orphan { dc: d.name.clone(), folder: format!("{{{g}}}") }));
        }
    }
    let dcs = dcs
        .iter()
        .map(|d| DcRead {
            name: d.name.clone(),
            pdc: d.name.eq_ignore_ascii_case(pdc),
            error: match &d.holding {
                Holding::Unreadable(why) => Some(why.clone()),
                Holding::Read { .. } => None,
            },
            note: match &d.holding {
                Holding::Read { no_policies: true, .. } => Some(format!(
                    "Its sysvol share has no {realm}/Policies folder: SYSVOL was never copied to this DC, so a client that asks it gets no GPOs."
                )),
                _ => None,
            },
        })
        .collect();
    Report { pdc: pdc.to_string(), dcs, gpos: out, scripts, orphans }
}

// ── the full comparison, on request ─────────────────────────────────────────
//
// Pages compare versions and file lists, which is quick. This reads one GPO
// on every DC in full: each file's SHA-256 (sync tools change timestamps, so
// those say nothing) and each file's and folder's permissions.

/// One entry in an access list, in a form two DCs can be compared by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Grant {
    pub sid: String,
    pub deny: bool,
    pub mask: u32,
    /// Inheritance flags, without INHERITED.
    pub flags: u8,
    pub inherited: bool,
}

/// Who owns a file or folder and who may do what with it.
#[derive(Debug, Clone, PartialEq)]
pub struct Access {
    pub owner: Option<String>,
    pub group: Option<String>,
    /// It takes nothing from the folder above.
    pub protected: bool,
    /// Sorted: Samba writes the same entries in the same order, and a sync
    /// that keeps them does too, so the order alone is not reported.
    pub grants: Vec<Grant>,
    /// Windows cannot read these permissions at all.
    pub windows_unreadable: bool,
}

impl Access {
    pub fn of(d: &crate::sd::Descriptor) -> Access {
        let sid = |b: Option<&[u8]>| b.and_then(crate::ldap::sid_string);
        let mut grants: Vec<Grant> = d
            .entries()
            .into_iter()
            .map(|e| Grant {
                sid: crate::ldap::sid_string(&e.sid).unwrap_or_else(|| "an unreadable SID".to_string()),
                deny: e.deny,
                mask: e.mask,
                flags: e.flags,
                inherited: e.inherited,
            })
            .collect();
        grants.sort();
        Access { owner: sid(d.owner()), group: sid(d.group()), protected: d.dacl_protected(), grants, windows_unreadable: d.windows_rejects() }
    }

    pub fn sids(&self) -> impl Iterator<Item = &String> {
        self.owner.iter().chain(self.group.iter()).chain(self.grants.iter().map(|g| &g.sid))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    Folder,
    /// A link, listed but never followed.
    Link,
    /// SHA-256, in hex.
    Sha256(String),
    /// Larger than the limit: compared by size only.
    TooLarge,
}

/// A file or folder of a GPO, read in full.
#[derive(Debug, Clone)]
pub struct Item {
    /// Inside the GPO's folder; empty for the folder itself.
    pub path: String,
    pub size: u64,
    pub content: Content,
    pub access: Result<Access, String>,
}

/// One DC's copy of a GPO, read in full.
#[derive(Debug, Clone)]
pub enum Full {
    Unreadable(String),
    Missing,
    /// By lowercased path.
    Read(BTreeMap<String, Item>),
}

#[derive(Debug, Clone)]
pub struct FullDc {
    pub name: String,
    pub full: Full,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullCell {
    pub dc: String,
    pub state: State,
    pub label: &'static str,
    /// Why it is missing or unknown.
    pub detail: String,
    pub reference: bool,
    /// Files and folders here and not there, or with other contents.
    pub contents: Vec<String>,
    /// Owners and access lists that differ.
    pub permissions: Vec<String>,
    /// What could not be compared, such as a file over the size limit.
    pub not_compared: Vec<String>,
    /// Files and folders whose permissions Windows cannot read.
    pub windows: Vec<String>,
    /// Files read and hashed.
    pub files: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullReport {
    pub guid: String,
    pub name: String,
    /// The DC the others are compared with; empty when no DC has the folder.
    pub reference: String,
    pub cells: Vec<FullCell>,
    pub limit: String,
}

/// At most this many lines of each kind for one DC.
const MAX_LINES: usize = 12;

fn shown(path: &str) -> String {
    if path.is_empty() { "The GPO's folder".to_string() } else { path.to_string() }
}

/// What an access mask allows on a file or folder, in the words Windows uses.
pub fn describe_rights(mask: u32) -> String {
    match mask {
        0x001F_01FF | 0x1000_0000 => "full control".to_string(),
        0x0013_01BF | 0xE001_0000 => "modify".to_string(),
        0x0012_00A9 | 0xA000_0000 => "read and execute".to_string(),
        0x0012_0089 | 0x8000_0000 => "read".to_string(),
        0x0012_0116 | 0x4000_0000 => "write".to_string(),
        m => format!("the rights 0x{m:08X}"),
    }
}

fn describe_grant(g: &Grant, names: &HashMap<String, String>) -> String {
    let who = names.get(&g.sid).cloned().unwrap_or_else(|| g.sid.clone());
    let verb = if g.deny { "is denied" } else { "has" };
    let mut s = format!("{who} {verb} {}", describe_rights(g.mask));
    if g.flags & crate::sd::INHERIT_ONLY != 0 {
        s.push_str(" on what is inside");
    }
    if g.inherited {
        s.push_str(" (inherited)");
    }
    s
}

/// How the permissions of `path` here differ from the reference's.
fn access_differences(path: &str, have: &Access, want: &Access, ref_dc: &str, names: &HashMap<String, String>, out: &mut Vec<String>) {
    let name = |sid: &Option<String>| match sid {
        Some(s) => names.get(s).cloned().unwrap_or_else(|| s.clone()),
        None => "nobody".to_string(),
    };
    let what = shown(path);
    if have.owner != want.owner {
        out.push(format!("{what}: owned by {}, by {} on {ref_dc}", name(&have.owner), name(&want.owner)));
    }
    if have.group != want.group {
        out.push(format!("{what}: its group is {}, {} on {ref_dc}", name(&have.group), name(&want.group)));
    }
    if have.protected != want.protected {
        out.push(if have.protected {
            format!("{what}: does not inherit permissions from the folder above; on {ref_dc} it does")
        } else {
            format!("{what}: inherits permissions from the folder above; on {ref_dc} it does not")
        });
    }
    for g in &have.grants {
        if !want.grants.contains(g) {
            out.push(format!("{what}: {} here, not on {ref_dc}", describe_grant(g, names)));
        }
    }
    for g in &want.grants {
        if !have.grants.contains(g) {
            out.push(format!("{what}: {} on {ref_dc}, not here", describe_grant(g, names)));
        }
    }
}

fn trim(mut lines: Vec<String>) -> Vec<String> {
    let more = lines.len().saturating_sub(MAX_LINES);
    if more > 0 {
        lines.truncate(MAX_LINES);
        lines.push(format!("and {more} more"));
    }
    lines
}

/// Compare one GPO, read in full on every DC, with the first DC that has
/// it: the PDC emulator, when `dcs` lists it first and it has the folder.
/// `names` names the SIDs in the access lists.
pub fn full_report(guid: &str, name: &str, dcs: &[FullDc], names: &HashMap<String, String>, limit: u64) -> FullReport {
    let reference = dcs.iter().find_map(|d| match &d.full {
        Full::Read(items) => Some((d.name.as_str(), items)),
        _ => None,
    });
    let not_compared_by = |items: &BTreeMap<String, Item>| -> Vec<String> {
        let mut out = Vec::new();
        for item in items.values() {
            if item.content == Content::TooLarge {
                out.push(format!("{}: larger than {}, compared by size only", item.path, size_text(limit)));
            }
            if let Err(e) = &item.access {
                out.push(format!("{}: its permissions could not be read ({e})", shown(&item.path)));
            }
        }
        out
    };
    let cells = dcs
        .iter()
        .map(|d| {
            let files = match &d.full {
                Full::Read(items) => items.values().filter(|i| matches!(i.content, Content::Sha256(_))).count(),
                _ => 0,
            };
            let mut cell = FullCell {
                dc: d.name.clone(),
                state: State::InSync,
                label: "",
                detail: String::new(),
                reference: false,
                contents: Vec::new(),
                permissions: Vec::new(),
                not_compared: Vec::new(),
                windows: Vec::new(),
                files,
            };
            match (&d.full, reference) {
                (Full::Unreadable(why), _) => {
                    cell.state = State::Unknown;
                    cell.detail = why.clone();
                }
                (Full::Missing, _) => {
                    cell.state = State::Missing;
                    cell.detail = "The folder is not in this DC's SYSVOL.".to_string();
                }
                (Full::Read(items), Some((ref_dc, _))) if ref_dc == d.name => {
                    cell.reference = true;
                    cell.not_compared = not_compared_by(items);
                }
                (Full::Read(items), Some((ref_dc, want_items))) => {
                    cell.not_compared = not_compared_by(items);
                    for (key, want) in want_items {
                        let Some(have) = items.get(key) else {
                            cell.contents.push(format!("{} is missing", want.path));
                            continue;
                        };
                        match (&have.content, &want.content) {
                            (a, b) if a == b && (have.size == want.size || *a == Content::Folder) => {}
                            (Content::Folder, _) | (_, Content::Folder) => {
                                cell.contents.push(format!("{} is a file on one DC and a folder on the other", want.path));
                            }
                            _ if have.size != want.size => {
                                cell.contents.push(format!("{} has {} bytes, {} on {ref_dc}", want.path, have.size, want.size));
                            }
                            (Content::TooLarge, Content::TooLarge) => {}
                            _ => cell.contents.push(format!("{} has other contents than on {ref_dc}", want.path)),
                        }
                        if let (Ok(a), Ok(b)) = (&have.access, &want.access) {
                            access_differences(&want.path, a, b, ref_dc, names, &mut cell.permissions);
                        }
                    }
                    for (key, have) in items {
                        if !want_items.contains_key(key) {
                            cell.contents.push(format!("{} is not on {ref_dc}", have.path));
                        }
                    }
                    cell.state = if !cell.contents.is_empty() {
                        State::Different
                    } else if !cell.permissions.is_empty() {
                        State::Permissions
                    } else {
                        State::InSync
                    };
                }
                (Full::Read(_), None) => {}
            }
            if let Full::Read(items) = &d.full {
                cell.windows = items.values().filter(|i| i.access.as_ref().is_ok_and(|a| a.windows_unreadable)).map(|i| shown(&i.path)).collect();
            }
            cell.label = cell.state.label();
            cell.windows = trim(cell.windows);
            cell.contents = trim(cell.contents);
            cell.permissions = trim(cell.permissions);
            cell.not_compared = trim(cell.not_compared);
            cell
        })
        .collect();
    FullReport {
        guid: guid.to_string(),
        name: name.to_string(),
        reference: reference.map(|(dc, _)| dc.to_string()).unwrap_or_default(),
        cells,
        limit: size_text(limit),
    }
}

fn size_text(bytes: u64) -> String {
    if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
        format!("{} MB", bytes / (1024 * 1024))
    } else {
        format!("{bytes} bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "31B2F340-016D-11D2-945F-00C04FB984F9";

    fn copy(version: u32, files: &[(&str, u64)]) -> Copy {
        let mut c = Copy { version: Some(version), ..Default::default() };
        c.add(Entry { path: "GPT.INI".into(), size: 23, folder: false });
        for (path, size) in files {
            c.add(Entry { path: path.to_string(), size: *size, folder: false });
        }
        c
    }

    fn dc(name: &str, gpo: Option<Copy>) -> DcHolding {
        let gpos = gpo.map(|c| HashMap::from([(G.to_string(), c)])).unwrap_or_default();
        DcHolding { name: name.into(), holding: Holding::Read { gpos, scripts: None, no_policies: false } }
    }

    fn directory(version: u32) -> Vec<DirectoryGpo> {
        vec![DirectoryGpo { guid: G.into(), name: "Default Domain Policy".into(), version, path: expected_path("lab.test", G) }]
    }

    fn states(r: &Report) -> Vec<(String, State)> {
        r.gpos[0].cells.iter().map(|c| (c.dc.clone(), c.state)).collect()
    }

    #[test]
    fn versions_are_read_from_gpt_ini() {
        assert_eq!(gpt_ini_version("[General]\r\nVersion=65539\r\ndisplayName=New\r\n"), Some(65539));
        assert_eq!(gpt_ini_version("[general]\nversion = 4\n"), Some(4));
        assert_eq!(gpt_ini_version("[General]\n"), None);
        assert_eq!(describe_version(65539), "version 65539 (computer 3, user 1)");
    }

    #[test]
    fn the_same_copy_everywhere_is_in_sync() {
        let c = copy(3, &[("Machine/Registry.pol", 96)]);
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(c.clone())), dc("DC2", Some(c))]);
        assert_eq!(states(&r), [("DC1".into(), State::InSync), ("DC2".into(), State::InSync)]);
        assert!(r.gpos[0].cells[0].reference && !r.gpos[0].cells[1].reference);
        assert_eq!(r.drifted().count(), 0);
        assert!(r.orphans.is_empty());
    }

    #[test]
    fn a_dc_behind_the_pdc_is_older_and_one_ahead_newer() {
        let pdc = copy(3, &[]);
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(pdc.clone())), dc("DC2", Some(copy(1, &[])))]);
        let cell = &r.gpos[0].cells[1];
        assert_eq!(cell.state, State::Older);
        assert_eq!(cell.detail, "Version 1 (computer 1, user 0); DC1 has version 3 (computer 3, user 0).");

        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(pdc)), dc("DC2", Some(copy(65539, &[])))]);
        assert_eq!(r.gpos[0].cells[1].state, State::Newer);
        assert_eq!(r.gpos[0].state, State::Newer);

        // Computer half ahead, user half behind: neither.
        let r = report("lab.test", "DC1", &directory(65537), &[dc("DC1", Some(copy(65537, &[]))), dc("DC2", Some(copy(2, &[])))]);
        assert_eq!(r.gpos[0].cells[1].state, State::Different);
    }

    #[test]
    fn the_same_version_with_other_files_is_different() {
        let pdc = copy(3, &[("Machine/Registry.pol", 96), ("User/Scripts/logon.bat", 10)]);
        let other = copy(3, &[("machine/registry.pol", 120), ("Machine/extra.txt", 1)]);
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(pdc)), dc("DC2", Some(other))]);
        let cell = &r.gpos[0].cells[1];
        assert_eq!(cell.state, State::Different);
        assert!(cell.detail.contains("Machine/Registry.pol has 120 bytes, 96 on DC1"), "{}", cell.detail);
        assert!(cell.detail.contains("User/Scripts/logon.bat is missing"), "{}", cell.detail);
        assert!(cell.detail.contains("Machine/extra.txt is not on DC1"), "{}", cell.detail);
    }

    #[test]
    fn a_missing_folder_and_an_unreadable_dc_are_named() {
        let dcs = [
            dc("DC1", Some(copy(3, &[]))),
            dc("DC2", None),
            DcHolding { name: "DC3".into(), holding: Holding::Unreadable("port 445 unreachable".into()) },
        ];
        let r = report("lab.test", "DC1", &directory(3), &dcs);
        assert_eq!(
            states(&r),
            [("DC1".into(), State::InSync), ("DC2".into(), State::Missing), ("DC3".into(), State::Unknown)]
        );
        assert_eq!(r.gpos[0].state, State::Missing, "missing outranks unknown");
        assert_eq!(r.unread().count(), 1);
        assert_eq!(r.dcs[2].error.as_deref(), Some("port 445 unreachable"));

        // A DC SYSVOL was never copied to: read, every GPO missing, and said once.
        let empty = DcHolding { name: "DC2".into(), holding: Holding::Read { gpos: HashMap::new(), scripts: None, no_policies: true } };
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(copy(3, &[]))), empty]);
        assert_eq!(r.gpos[0].cells[1].state, State::Missing);
        assert!(r.dcs[1].error.is_none());
        assert!(r.dcs[1].note.as_deref().unwrap().contains("no lab.test/Policies folder"));
    }

    #[test]
    fn without_the_pdcs_copy_the_one_the_directory_names_is_the_reference() {
        let dcs = [dc("DC1", None), dc("DC2", Some(copy(1, &[]))), dc("DC3", Some(copy(3, &[])))];
        let r = report("lab.test", "DC1", &directory(3), &dcs);
        assert_eq!(states(&r), [("DC1".into(), State::Missing), ("DC2".into(), State::Older), ("DC3".into(), State::InSync)]);
        assert!(r.gpos[0].cells[2].reference);
        assert!(r.gpos[0].notes.is_empty(), "DC3 has the directory's version");

        // An unreadable PDC: the others are still compared.
        let dcs = [
            DcHolding { name: "DC1".into(), holding: Holding::Unreadable("down".into()) },
            dc("DC2", Some(copy(3, &[]))),
            dc("DC3", Some(copy(3, &[]))),
        ];
        let r = report("lab.test", "DC1", &directory(3), &dcs);
        assert_eq!(states(&r), [("DC1".into(), State::Unknown), ("DC2".into(), State::InSync), ("DC3".into(), State::InSync)]);
    }

    #[test]
    fn problems_with_the_gpo_itself_are_notes() {
        let mut gpos = directory(5);
        gpos[0].path = "\\\\lab.test\\SysVol\\lab.test\\Policies\\{00000000-0000-0000-0000-000000000000}".into();
        let r = report("lab.test", "DC1", &gpos, &[dc("DC1", Some(copy(3, &[])))]);
        let notes = &r.gpos[0].notes;
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("never follows the stored path"));
        assert!(notes[1].contains("The directory says version 5"), "{}", notes[1]);
        assert_eq!(r.drifted().count(), 1);

        // Case differs, as Windows writes it: the same path.
        let mut gpos = directory(3);
        gpos[0].path = format!("\\\\LAB.TEST\\sysvol\\lab.test\\Policies\\{{{G}}}");
        assert!(report("lab.test", "DC1", &gpos, &[dc("DC1", Some(copy(3, &[])))]).gpos[0].notes.is_empty());
    }

    #[test]
    fn permissions_windows_cannot_read_are_a_note_naming_the_dcs() {
        let mut old = copy(3, &[]);
        old.windows_unreadable = true;
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(old.clone())), dc("DC2", Some(copy(3, &[]))), dc("DC3", Some(old))]);
        let g = &r.gpos[0];
        assert_eq!(g.windows_unreadable, ["DC1", "DC3"]);
        assert_eq!(states(&r), [("DC1".into(), State::InSync), ("DC2".into(), State::InSync), ("DC3".into(), State::InSync)]);
        assert_eq!(g.notes.len(), 1);
        assert!(g.notes[0].starts_with("Windows cannot read the permissions of its folder on DC1 and DC3:"), "{}", g.notes[0]);
        assert_eq!(r.drifted().count(), 1, "a GPO to look at");
        assert_eq!(and_list(&["A".into(), "B".into(), "C".into()]), "A, B and C");

        let mut closed = copy(3, &[]);
        closed.permissions_unread = true;
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(copy(3, &[]))), dc("DC2", Some(closed))]);
        assert!(r.gpos[0].windows_unreadable.is_empty());
        assert!(r.gpos[0].notes[0].contains("could not read the permissions of its folder on DC2"), "not taken for fine: {:?}", r.gpos[0].notes);
    }

    #[test]
    fn folders_without_a_gpo_and_the_scripts_folder() {
        let orphan = "11111111-2222-3333-4444-555555555555";
        let mut scripts = Copy::default();
        scripts.add(Entry { path: "logon.bat".into(), size: 10, folder: false });
        let dc1 = DcHolding {
            name: "DC1".into(),
            holding: Holding::Read {
                gpos: HashMap::from([(G.to_string(), copy(3, &[])), (orphan.to_string(), copy(1, &[]))]),
                scripts: Some(scripts),
                no_policies: false,
            },
        };
        let r = report("lab.test", "DC1", &directory(3), &[dc1, dc("DC2", Some(copy(3, &[])))]);
        assert_eq!(r.orphans.len(), 1);
        assert_eq!((r.orphans[0].dc.as_str(), r.orphans[0].folder.as_str()), ("DC1", "{11111111-2222-3333-4444-555555555555}"));
        let scripts: Vec<State> = r.scripts.iter().map(|c| c.state).collect();
        assert_eq!(scripts, [State::InSync, State::Missing]);

        // No DC has one: nothing is missing.
        let r = report("lab.test", "DC1", &directory(3), &[dc("DC1", Some(copy(3, &[]))), dc("DC2", Some(copy(3, &[])))]);
        assert!(r.scripts.iter().all(|c| c.state == State::InSync));
    }

    #[test]
    fn gpos_with_sudo_rules_come_first_among_the_drifted() {
        let other = "11111111-2222-3333-4444-555555555555";
        let gpos = vec![
            DirectoryGpo { guid: G.into(), name: "A".into(), version: 3, path: expected_path("lab.test", G) },
            DirectoryGpo { guid: other.into(), name: "B sudo".into(), version: 3, path: expected_path("lab.test", other) },
        ];
        let with_sudo = copy(3, &[("Machine/VGP/VTLA/Sudo/SudoersConfiguration/manifest.xml", 400)]);
        let dc1 = DcHolding {
            name: "DC1".into(),
            holding: Holding::Read {
                gpos: HashMap::from([(G.to_string(), copy(3, &[])), (other.to_string(), with_sudo)]),
                scripts: None,
                no_policies: false,
            },
        };
        let dc2 = DcHolding {
            name: "DC2".into(),
            holding: Holding::Read {
                gpos: HashMap::from([(G.to_string(), copy(1, &[])), (other.to_string(), copy(1, &[]))]),
                scripts: None,
                no_policies: false,
            },
        };
        let r = report("lab.test", "DC1", &gpos, &[dc1, dc2]);
        assert_eq!(r.gpos.iter().map(|g| (g.name.as_str(), g.sudo)).collect::<Vec<_>>(), [("B sudo", true), ("A", false)]);
    }

    #[test]
    fn the_worst_gpos_come_first() {
        let other = "11111111-2222-3333-4444-555555555555";
        let gpos = vec![
            DirectoryGpo { guid: G.into(), name: "A".into(), version: 3, path: expected_path("lab.test", G) },
            DirectoryGpo { guid: other.into(), name: "B".into(), version: 3, path: expected_path("lab.test", other) },
        ];
        let held = |both: bool| {
            let mut m = HashMap::from([(G.to_string(), copy(3, &[]))]);
            if both {
                m.insert(other.to_string(), copy(3, &[]));
            }
            m
        };
        let dcs = [
            DcHolding { name: "DC1".into(), holding: Holding::Read { gpos: held(true), scripts: None, no_policies: false } },
            DcHolding { name: "DC2".into(), holding: Holding::Read { gpos: held(false), scripts: None, no_policies: false } },
        ];
        let r = report("lab.test", "DC1", &gpos, &dcs);
        assert_eq!(r.gpos.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["B", "A"]);
        assert_eq!(r.gpos[0].label, "Missing");
    }

    // ── the full comparison ──

    const ADMINS: &str = "S-1-5-21-1-2-3-512";
    const AUTH: &str = "S-1-5-11";

    fn grant(sid: &str, mask: u32) -> Grant {
        Grant { sid: sid.into(), deny: false, mask, flags: 0x03, inherited: false }
    }

    fn access(grants: &[Grant]) -> Result<Access, String> {
        let mut grants = grants.to_vec();
        grants.sort();
        Ok(Access { owner: Some(ADMINS.into()), group: Some(ADMINS.into()), protected: true, grants, windows_unreadable: false })
    }

    fn standard() -> Result<Access, String> {
        access(&[grant(ADMINS, 0x001F_01FF), grant(AUTH, 0x0012_00A9)])
    }

    fn item(path: &str, content: Content, size: u64) -> (String, Item) {
        (path.to_lowercase(), Item { path: path.into(), size, content, access: standard() })
    }

    fn gpo(files: &[(&str, &str, u64)]) -> BTreeMap<String, Item> {
        let mut items: BTreeMap<String, Item> = [item("", Content::Folder, 0), item("Machine", Content::Folder, 0)].into();
        for (path, hash, size) in files {
            let (k, v) = item(path, Content::Sha256(hash.to_string()), *size);
            items.insert(k, v);
        }
        items
    }

    fn names() -> HashMap<String, String> {
        [(ADMINS.to_string(), "Domain Admins".to_string()), (AUTH.to_string(), "Authenticated Users".to_string())].into()
    }

    fn full(dcs: Vec<(&str, Full)>) -> FullReport {
        let dcs: Vec<FullDc> = dcs.into_iter().map(|(n, f)| FullDc { name: n.into(), full: f }).collect();
        full_report(G, "Default Domain Policy", &dcs, &names(), 16 * 1024 * 1024)
    }

    #[test]
    fn the_same_files_and_permissions_are_in_sync() {
        let files = [("GPT.INI", "aa", 22), ("Machine/Registry.pol", "bb", 100)];
        let r = full(vec![("DC1", Full::Read(gpo(&files))), ("DC2", Full::Read(gpo(&files)))]);
        assert_eq!(r.reference, "DC1");
        assert!(r.cells[0].reference);
        assert_eq!(r.cells[1].state, State::InSync);
        assert_eq!(r.cells[1].files, 2);
        assert!(r.cells[1].contents.is_empty() && r.cells[1].permissions.is_empty());
    }

    #[test]
    fn a_file_changed_at_the_same_size_is_found() {
        let r = full(vec![
            ("DC1", Full::Read(gpo(&[("GPT.INI", "aa", 22), ("Machine/Registry.pol", "bb", 100)]))),
            ("DC2", Full::Read(gpo(&[("GPT.INI", "aa", 22), ("Machine/Registry.pol", "cc", 100), ("Machine/extra.txt", "dd", 6)]))),
        ]);
        let c = &r.cells[1];
        assert_eq!(c.state, State::Different);
        assert_eq!(c.contents, ["Machine/Registry.pol has other contents than on DC1", "Machine/extra.txt is not on DC1"]);
    }

    #[test]
    fn other_permissions_are_named_with_who_and_what() {
        let mut changed = gpo(&[("GPT.INI", "aa", 22)]);
        changed.get_mut("machine").unwrap().access = access(&[grant(ADMINS, 0x001F_01FF)]);
        let mut owned = changed.get("gpt.ini").unwrap().access.clone().unwrap();
        owned.owner = Some("S-1-5-21-1-2-3-1105".into());
        owned.protected = false;
        changed.get_mut("gpt.ini").unwrap().access = Ok(owned);
        let r = full(vec![("DC1", Full::Read(gpo(&[("GPT.INI", "aa", 22)]))), ("DC2", Full::Read(changed))]);
        let c = &r.cells[1];
        assert_eq!(c.state, State::Permissions);
        assert_eq!(c.label, "Other permissions");
        assert!(c.contents.is_empty());
        assert_eq!(
            c.permissions,
            [
                "GPT.INI: owned by S-1-5-21-1-2-3-1105, by Domain Admins on DC1",
                "GPT.INI: inherits permissions from the folder above; on DC1 it does not",
                "Machine: Authenticated Users has read and execute on DC1, not here",
            ]
        );
    }

    #[test]
    fn permissions_windows_cannot_read_are_listed_on_every_dc() {
        let mut old = gpo(&[("GPT.INI", "aa", 22)]);
        for key in ["", "gpt.ini"] {
            old.get_mut(key).unwrap().access.as_mut().unwrap().windows_unreadable = true;
        }
        let r = full(vec![("DC1", Full::Read(old.clone())), ("DC2", Full::Read(old)), ("DC3", Full::Read(gpo(&[("GPT.INI", "aa", 22)])))]);
        assert_eq!(r.cells[0].windows, ["The GPO's folder", "GPT.INI"], "on the reference too");
        assert_eq!((r.cells[1].state, r.cells[1].windows.len()), (State::InSync, 2));
        assert!(r.cells[2].windows.is_empty());
    }

    #[test]
    fn missing_unreadable_and_too_large_are_never_in_sync() {
        let mut big = gpo(&[]);
        let (k, v) = item("Machine/big.msi", Content::TooLarge, 20 * 1024 * 1024);
        big.insert(k, v);
        let r = full(vec![
            ("DC1", Full::Read(big.clone())),
            ("DC2", Full::Missing),
            ("DC3", Full::Unreadable("port 445 unreachable".into())),
            ("DC4", Full::Read(big)),
        ]);
        assert_eq!(r.cells[1].state, State::Missing);
        assert_eq!((r.cells[2].state, r.cells[2].detail.as_str()), (State::Unknown, "port 445 unreachable"));
        assert_eq!(r.cells[3].state, State::InSync);
        assert_eq!(r.cells[3].not_compared, ["Machine/big.msi: larger than 16 MB, compared by size only"]);
        assert_eq!(r.limit, "16 MB");
    }

    #[test]
    fn without_the_pdc_the_next_dc_is_the_reference() {
        let r = full(vec![("DC1", Full::Missing), ("DC2", Full::Read(gpo(&[]))), ("DC3", Full::Read(gpo(&[("GPT.INI", "aa", 22)])))]);
        assert_eq!(r.reference, "DC2");
        assert_eq!(r.cells[2].contents, ["GPT.INI is not on DC2"]);
    }

    #[test]
    fn rights_are_named_as_windows_names_them() {
        assert_eq!(describe_rights(0x001F_01FF), "full control");
        assert_eq!(describe_rights(0xA000_0000), "read and execute");
        assert_eq!(describe_rights(0x0000_0001), "the rights 0x00000001");
        let g = Grant { sid: AUTH.into(), deny: true, mask: 0x1000_0000, flags: crate::sd::INHERIT_ONLY | 0x03, inherited: true };
        assert_eq!(describe_grant(&g, &names()), "Authenticated Users is denied full control on what is inside (inherited)");
    }
}
