//! Tests against a real Samba DC: the changes EasyDC makes, made on a DC.
//!
//! The other tests use no DC, and a change the DC refuses (or takes in a way
//! EasyDC does not expect) only shows on a real one. CI starts a throwaway DC
//! for each Samba version it tests and runs these against it. They are
//! ignored otherwise, so `cargo test` needs no network. To run them against
//! a test domain of your own:
//!
//! ```text
//! EASYDC_TEST_DC=ldaps://dc1.ci.test \
//! EASYDC_TEST_DC_USER='CN=Administrator,CN=Users,DC=ci,DC=test' \
//! EASYDC_TEST_DC_PASSWORD='...' \
//! cargo test dc_tests -- --ignored --test-threads=1
//! ```
//!
//! Each test works in an OU of its own, named "EasyDC test" and a random
//! suffix, and removes it at the end, whether it passed or not. A few also
//! make a password policy, or give self-service's account a right on the
//! Password Settings Container, and remove those too. Never point them at a
//! production domain.
//!
//! EASYDC_TEST_DC_SUDO and EASYDC_TEST_DC_SSH_KEYS make the tests of sudo
//! rules and of self-service's SSH keys fail, rather than skip, when the DC
//! lacks their schema, as CI's DC has them.

use ldap3::{Scope, SearchEntry};

use crate::ldap::{self, LdapResult};
use crate::models::Server;

const IGNORED: &str = "needs a test DC: set EASYDC_TEST_DC";

fn server() -> Server {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set. {IGNORED}."));
    Server {
        id: 0,
        name: "test DC".into(),
        ldap_url: var("EASYDC_TEST_DC"),
        bind_dn: var("EASYDC_TEST_DC_USER"),
        bind_password: var("EASYDC_TEST_DC_PASSWORD"),
        // A test DC has its own self-made certificate.
        skip_tls: true,
    }
}

/// A short random name, within the 20 characters an account name may have.
fn unique(prefix: &str) -> String {
    format!("{prefix}{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
}

/// A password every Samba version's default policy takes.
fn password() -> String {
    format!("Ez-{}-Dc9!", &uuid::Uuid::new_v4().simple().to_string()[..10])
}

macro_rules! check {
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+));
        }
    };
}

/// An OU for one test, removed with everything in it when the test ends.
struct TestOu {
    dn: String,
}

impl TestOu {
    async fn new(conn: &mut ldap3::Ldap, base_dn: &str) -> TestOu {
        let name = unique("EasyDC test ");
        ldap::create_ou(conn, base_dn, &name, "Made by EasyDC's DC tests; safe to delete.").await.expect("create the test OU");
        TestOu { dn: format!("OU={name},{base_dn}") }
    }

    /// Delete the OU and everything in it, deepest first.
    async fn remove(self, conn: &mut ldap3::Ldap) {
        let found = conn.search(&self.dn, Scope::Subtree, "(objectClass=*)", vec!["1.1"]).await;
        let mut dns: Vec<String> = match found.and_then(|r| r.success()) {
            Ok((entries, _)) => entries.into_iter().map(|e| SearchEntry::construct(e).dn).collect(),
            Err(e) => {
                eprintln!("could not list {} to remove it: {e}", self.dn);
                return;
            }
        };
        dns.sort_by_key(|dn| std::cmp::Reverse(dn.len()));
        for dn in dns {
            if let Err(e) = conn.delete(&dn).await.and_then(|r| r.success()) {
                eprintln!("could not delete {dn}: {e}");
            }
        }
    }
}

/// Run a test's steps in a fresh OU, remove the OU, then fail if a step did.
async fn in_test_ou<F>(steps: F)
where
    F: for<'a> AsyncFnOnce(&'a Server, &'a mut ldap3::Ldap, &'a str, &'a str) -> LdapResult<()>,
{
    let server = server();
    let (mut conn, base_dn) = ldap::open_new(&server).await.expect("connect to the test DC");
    let ou = TestOu::new(&mut conn, &base_dn).await;
    let result = steps(&server, &mut conn, &base_dn, &ou.dn).await;
    ou.remove(&mut conn).await;
    if let Err(e) = result {
        panic!("{e}");
    }
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_user_from_creation_to_deletion() {
    in_test_ou(async |server, conn, base_dn, ou| {
        let name = unique("ezu");
        let first = password();
        ldap::create_user(
            conn,
            base_dn,
            &ldap::NewUser {
                username: &name,
                first_name: "Test",
                last_name: &name,
                email: "",
                password: &first,
                profile: Default::default(),
                parent: ou,
                must_change: false,
            },
        )
        .await?;

        let users = ldap::list_users(conn, base_dn).await?;
        let user = users.iter().find(|u| u.username == name).ok_or("the new user is not listed")?;
        check!(user.enabled, "the new user is disabled");
        check!(user.dn.ends_with(ou), "the user is not in the OU: {}", user.dn);

        // The password works for a domain sign-in to EasyDC.
        let signed_in = ldap::check_domain_password(server, &name, &first).await;
        check!(signed_in.is_ok(), "the user's password was refused: {signed_in:?}");
        let wrong = ldap::check_domain_password(server, &name, "Not-the-password-1").await;
        check!(matches!(wrong, Err(ldap::DomainSignIn::Refused)), "a wrong password was not refused: {wrong:?}");

        let target = ldap::find_user_for_change(conn, base_dn, &name, &server.bind_dn).await?;
        ldap::set_user_enabled(conn, &target, false).await?;
        let users = ldap::list_users(conn, base_dn).await?;
        check!(users.iter().any(|u| u.username == name && !u.enabled), "the user is not disabled");
        let disabled = ldap::check_domain_password(server, &name, &first).await;
        check!(matches!(disabled, Err(ldap::DomainSignIn::Disabled)), "a disabled user could sign in: {disabled:?}");

        let target = ldap::find_user_for_change(conn, base_dn, &name, &server.bind_dn).await?;
        ldap::set_user_enabled(conn, &target, true).await?;
        let second = password();
        ldap::reset_password(conn, &target.dn, &second, false).await?;
        let signed_in = ldap::check_domain_password(server, &name, &second).await;
        check!(signed_in.is_ok(), "the new password was refused: {signed_in:?}");

        ldap::delete_user(conn, base_dn, &name).await?;
        let users = ldap::list_users(conn, base_dn).await?;
        check!(!users.iter().any(|u| u.username == name), "the user is still there after deleting it");
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_group_and_its_members() {
    in_test_ou(async |_server, conn, base_dn, ou| {
        let user = unique("ezm");
        ldap::create_user(
            conn,
            base_dn,
            &ldap::NewUser {
                username: &user,
                first_name: "",
                last_name: "",
                email: "",
                password: &password(),
                profile: Default::default(),
                parent: ou,
                must_change: false,
            },
        )
        .await?;
        let group = unique("ezg");
        // Global security.
        ldap::create_group(conn, base_dn, &ldap::NewGroup { name: &group, description: "test", group_type: -2147483646, parent: ou })
            .await?;

        ldap::add_group_member(conn, base_dn, &group, &user).await?;
        let detail = ldap::group_detail(conn, base_dn, &group).await?;
        let member = detail.members.iter().find(|m| m.name.eq_ignore_ascii_case(&user)).ok_or("the user is not a member")?;
        check!(member.kind == "user", "the member is a {}, not a user", member.kind);
        let (_, groups) = ldap::user_groups(conn, base_dn, &user).await?;
        check!(groups.iter().any(|g| g.name == group), "the user's groups do not include {group}");

        ldap::remove_group_member(conn, base_dn, &group, &member.dn).await?;
        let detail = ldap::group_detail(conn, base_dn, &group).await?;
        check!(detail.members.is_empty(), "the group still has members: {:?}", detail.members.iter().map(|m| &m.name).collect::<Vec<_>>());

        ldap::delete_group(conn, base_dn, &group).await?;
        check!(ldap::group_detail(conn, base_dn, &group).await.is_err(), "the group is still there after deleting it");
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn an_admin_is_named_by_the_group_they_are_directly_in() {
    in_test_ou(async |_server, conn, base_dn, ou| {
        let user = unique("eza");
        ldap::create_user(
            conn,
            base_dn,
            &ldap::NewUser {
                username: &user,
                first_name: "",
                last_name: "",
                email: "",
                password: &password(),
                profile: Default::default(),
                parent: ou,
                must_change: false,
            },
        )
        .await?;
        let dn = format!("CN={user},{ou}");
        let powerful = ldap::Powerful::read(conn, base_dn).await?;
        let before = powerful.reason(conn, &dn).await?;
        check!(before.is_none(), "a new user is already an admin: {before:?}");

        // Domain Admins is in Administrators, so both are true; the direct
        // one is the clearer.
        ldap::add_group_member(conn, base_dn, "Domain Admins", &user).await?;
        let why = powerful.reason(conn, &dn).await;
        // Out of Domain Admins before anything can fail.
        ldap::remove_group_member(conn, base_dn, "Domain Admins", &dn).await?;
        let why = why?;
        check!(why.as_deref() == Some("is in Domain Admins"), "the guard said {why:?}");
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_password_policy_for_one_user() {
    in_test_ou(async |_server, conn, base_dn, ou| {
        let user = unique("ezp");
        ldap::create_user(
            conn,
            base_dn,
            &ldap::NewUser {
                username: &user,
                first_name: "",
                last_name: "",
                email: "",
                password: &password(),
                profile: Default::default(),
                parent: ou,
                must_change: false,
            },
        )
        .await?;
        let mut policy = ldap::get_password_policy(conn, base_dn).await?;
        policy.min_length = 14;
        let pso = unique("EasyDC test ");
        let created = ldap::create_pso(conn, base_dn, &ldap::PsoSettings { name: &pso, description: "test", precedence: 9999, policy }).await;
        // The policy lives outside the OU, so it is removed here whatever happens.
        let result = async {
            created?;
            ldap::apply_pso(conn, base_dn, &pso, &user).await?;
            let resultant = ldap::resultant_pso(conn, base_dn, &user).await?;
            check!(resultant.as_deref() == Some(pso.as_str()), "the user's resultant policy is {resultant:?}, not {pso}");
            Ok(())
        }
        .await;
        let deleted = ldap::delete_pso(conn, base_dn, &pso).await;
        result?;
        deleted
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_dns_record_added_and_removed() {
    in_test_ou(async |_server, conn, base_dn, _ou| {
        let domain = ldap::base_dn_to_domain(base_dn).to_lowercase();
        let zone = ldap::find_zone_dn(conn, base_dn, &domain).await?;
        let node = unique("ezdns");
        ldap::add_dns_record(conn, &zone, &node, "A", "192.0.2.10", 300).await?;
        let found = async {
            let nodes = ldap::list_dns_records(conn, &zone).await?;
            let record = nodes
                .iter()
                .filter(|n| n.name.eq_ignore_ascii_case(&node))
                .flat_map(|n| n.records.iter())
                .find(|r| r.record_type == "A")
                .cloned()
                .ok_or("the record is not listed")?;
            check!(record.value == "192.0.2.10", "the record says {}", record.value);
            Ok(record)
        }
        .await;
        // The record is outside the OU: remove it here whatever happened.
        let raw = match &found {
            Ok(r) => r.raw_hex.clone(),
            Err(_) => String::new(),
        };
        if !raw.is_empty() {
            ldap::delete_dns_record(conn, &zone, &node, &raw).await?;
        }
        found?;
        let nodes = ldap::list_dns_records(conn, &zone).await?;
        check!(
            !nodes.iter().any(|n| n.name.eq_ignore_ascii_case(&node) && !n.records.is_empty()),
            "the record is still there after deleting it"
        );
        Ok(())
    })
    .await;
}

/// When a dynamic update removes a name's last record, Samba keeps the name
/// with one type 0 record and `dNSTombstoned`, and DNS no longer answers for
/// it. Adding or editing a record must bring the name back, as Samba's own
/// update does. The test makes such a name with LDAP, in the form Samba
/// 4.19.5 left on LAB.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_name_samba_tombstoned_takes_records_again() {
    use ldap3::Mod;
    use std::collections::HashSet;

    /// Samba's tombstone record: type 0, holding when the name was removed.
    fn tombstone() -> Vec<u8> {
        let nttime = (crate::db::unix_now() as u64 + 11_644_473_600) * 10_000_000;
        let mut r = vec![8, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0];
        r.extend([0u8; 12]);
        r.extend(nttime.to_le_bytes());
        r
    }

    /// The name's state: still marked deleted, and whether a tombstone is left.
    async fn state(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<(String, bool)> {
        let (entries, _) = conn
            .search(dn, Scope::Base, "(objectClass=dnsNode)", vec!["dNSTombstoned", "dnsRecord"])
            .await
            .and_then(|r| r.success())
            .map_err(|e| e.to_string())?;
        let e = SearchEntry::construct(entries.into_iter().next().ok_or("the name is gone")?);
        let flag = e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("dNSTombstoned")).and_then(|(_, v)| v.first().cloned());
        let records = e.bin_attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("dnsRecord")).map(|(_, v)| v.clone()).unwrap_or_default();
        Ok((flag.unwrap_or_default(), records.iter().any(|r| r.len() >= 4 && r[2] == 0 && r[3] == 0)))
    }

    in_test_ou(async |_server, conn, base_dn, _ou| {
        let domain = ldap::base_dn_to_domain(base_dn).to_lowercase();
        let zone = ldap::find_zone_dn(conn, base_dn, &domain).await?;
        let node = unique("eztomb");
        let dn = format!("DC={node},{zone}");
        let made = conn
            .add(
                &dn,
                vec![
                    ("objectClass".as_bytes().to_vec(), HashSet::from([b"top".to_vec(), b"dnsNode".to_vec()])),
                    ("dc".as_bytes().to_vec(), HashSet::from([node.as_bytes().to_vec()])),
                    ("dnsRecord".as_bytes().to_vec(), HashSet::from([tombstone()])),
                    ("dNSTombstoned".as_bytes().to_vec(), HashSet::from([b"TRUE".to_vec()])),
                ],
            )
            .await
            .and_then(|r| r.success());
        check!(made.is_ok(), "the DC refused the tombstoned name: {made:?}");

        let steps = async {
            let listed = |nodes: &[ldap::DnsNode]| nodes.iter().find(|n| n.name.eq_ignore_ascii_case(&node)).cloned();
            check!(listed(&ldap::list_dns_records(conn, &zone).await?).is_none(), "a deleted name with no records is listed");

            ldap::add_dns_record(conn, &zone, &node, "A", "192.0.2.20", 300).await?;
            let (flag, left) = state(conn, &dn).await?;
            check!(flag.eq_ignore_ascii_case("FALSE") && !left, "adding left the name deleted: {flag}, tombstone left: {left}");
            let found = listed(&ldap::list_dns_records(conn, &zone).await?).ok_or("the name is not listed after adding")?;
            check!(!found.tombstoned && found.records.len() == 1, "listed as {found:?}");

            // As an earlier EasyDC left such names: a record beside the tombstone.
            let damaged = conn
                .modify(
                    &dn,
                    vec![
                        Mod::Add(b"dnsRecord".to_vec(), HashSet::from([tombstone()])),
                        Mod::Replace(b"dNSTombstoned".to_vec(), HashSet::from([b"TRUE".to_vec()])),
                    ],
                )
                .await
                .and_then(|r| r.success());
            check!(damaged.is_ok(), "could not mark the name deleted again: {damaged:?}");
            let found = listed(&ldap::list_dns_records(conn, &zone).await?).ok_or("a deleted name with a record is not listed")?;
            check!(found.tombstoned, "it is not marked as not served");

            ldap::edit_dns_record(conn, &zone, &node, &found.records[0].raw_hex, "192.0.2.21", 300).await?;
            let (flag, left) = state(conn, &dn).await?;
            check!(flag.eq_ignore_ascii_case("FALSE") && !left, "editing left the name deleted: {flag}, tombstone left: {left}");
            let found = listed(&ldap::list_dns_records(conn, &zone).await?).ok_or("the name is not listed after editing")?;
            check!(found.records.iter().any(|r| r.value == "192.0.2.21"), "listed as {found:?}");
            Ok(())
        }
        .await;
        // The name is outside the OU: remove it whatever happened.
        let _ = conn.delete(&dn).await;
        steps
    })
    .await;
}

/// A GPO is an object and a folder in SYSVOL, written over SMB. Creating it
/// checks that the DC kept the folder's permissions on every part of it.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_gpo_and_its_folder() {
    in_test_ou(async |server, conn, base_dn, _ou| {
        let name = unique("EasyDC test GPO ");
        crate::sysvol::create_gpo(server, conn, base_dn, &name).await?;
        let gpos = ldap::list_gpos(conn, base_dn).await?;
        let gpo = gpos.iter().find(|g| g.display_name == name).ok_or("the new GPO is not listed")?;
        crate::sysvol::delete_gpo(server, conn, base_dn, &gpo.guid_url).await?;
        let gpos = ldap::list_gpos(conn, base_dn).await?;
        check!(!gpos.iter().any(|g| g.display_name == name), "the GPO is still there after deleting it");
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn one_gpo_is_compared_in_full() {
    in_test_ou(async |server, conn, base_dn, _ou| {
        let name = unique("EasyDC test GPO ");
        crate::sysvol::create_gpo(server, conn, base_dn, &name).await?;
        let gpos = ldap::list_gpos(conn, base_dn).await?;
        let guid = gpos.iter().find(|g| g.display_name == name).map(|g| g.guid_url.clone()).ok_or("the new GPO is not listed")?;
        let report = crate::sysvol::full_report(server, conn, base_dn, &guid).await;
        let refused = crate::sysvol::full_report(server, conn, base_dn, "../Policies").await;
        crate::sysvol::delete_gpo(server, conn, base_dn, &guid).await?;
        let report = report?;
        for c in &report.cells {
            eprintln!("{} {} {} files={} {:?} {:?} {:?}", c.dc, c.label, c.detail, c.files, c.contents, c.permissions, c.not_compared);
        }
        check!(refused.is_err(), "a path was taken for a GUID");
        let first = report.cells.first().ok_or("no DC in the report")?;
        check!(first.reference && first.dc == report.reference, "the first DC is not the reference: {}", report.reference);
        check!(first.state == crate::drift::State::InSync, "the reference is {}", first.label);
        check!(first.files == 1, "{} files read; a new GPO has only GPT.INI", first.files);
        check!(first.not_compared.is_empty(), "not compared on the PDC: {:?}", first.not_compared);
        Ok(())
    })
    .await;
}

/// A folder with the permissions EasyDC 0.6.0 to 0.7.3 wrote, which Windows
/// cannot read, is found, and repaired without changing who has which rights.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn permissions_windows_cannot_read_are_found_and_repaired() {
    in_test_ou(async |server, conn, base_dn, _ou| {
        let name = unique("EasyDC test GPO ");
        crate::sysvol::create_gpo(server, conn, base_dn, &name).await?;
        let gpos = ldap::list_gpos(conn, base_dn).await?;
        let guid = gpos.iter().find(|g| g.display_name == name).map(|g| g.guid_url.clone()).ok_or("the new GPO is not listed")?;
        let steps: LdapResult<()> = async {
            let find = |r: crate::drift::Report| r.gpos.into_iter().find(|g| g.guid.eq_ignore_ascii_case(&guid)).ok_or("the GPO is not in the report".to_string());
            let new = find(crate::sysvol::drift_report(server, conn, base_dn).await?)?;
            check!(new.windows_unreadable.is_empty(), "a new GPO's folder is unreadable to Windows on {:?}", new.windows_unreadable);

            crate::sysvol::write_as_0_6(server, conn, base_dn, &guid).await?;
            let old = find(crate::sysvol::drift_report(server, conn, base_dn).await?)?;
            eprintln!("found: {:?} {:?}", old.windows_unreadable, old.notes);
            check!(!old.windows_unreadable.is_empty(), "the old permissions were not found");
            let before = crate::sysvol::full_report(server, conn, base_dn, &guid).await?;
            let pdc = before.cells.first().ok_or("no DC in the full report")?;
            check!(pdc.windows == ["The GPO's folder", "GPT.INI"], "the full comparison lists {:?}", pdc.windows);

            let done = crate::sysvol::repair_for_windows(server, conn, base_dn, &guid).await?;
            eprintln!("repaired: {done}");
            check!(done.contains("2 files and folders rewritten"), "{done}");
            let fixed = find(crate::sysvol::drift_report(server, conn, base_dn).await?)?;
            check!(fixed.windows_unreadable.is_empty() && fixed.notes.is_empty(), "after the repair: {:?} {:?}", fixed.windows_unreadable, fixed.notes);
            let after = crate::sysvol::full_report(server, conn, base_dn, &guid).await?;
            let pdc = after.cells.first().ok_or("no DC in the full report")?;
            check!(pdc.windows.is_empty() && pdc.not_compared.is_empty(), "after the repair: {:?} {:?}", pdc.windows, pdc.not_compared);
            let again = crate::sysvol::repair_for_windows(server, conn, base_dn, &guid).await?;
            check!(again.contains("nothing to rewrite") && !again.contains("rewritten"), "a second repair: {again}");
            Ok(())
        }
        .await;
        crate::sysvol::delete_gpo(server, conn, base_dn, &guid).await?;
        steps
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn every_dcs_sysvol_is_compared() {
    in_test_ou(async |server, conn, base_dn, _ou| {
        let name = unique("EasyDC test GPO ");
        crate::sysvol::create_gpo(server, conn, base_dn, &name).await?;
        let report = crate::sysvol::drift_report(server, conn, base_dn).await;
        let gpos = ldap::list_gpos(conn, base_dn).await?;
        let guid = gpos.iter().find(|g| g.display_name == name).map(|g| g.guid_url.clone()).ok_or("the new GPO is not listed")?;
        crate::sysvol::delete_gpo(server, conn, base_dn, &guid).await?;
        let report = report?;
        for d in &report.dcs {
            eprintln!("{}{}: {} {}", d.name, if d.pdc { " (PDC)" } else { "" }, d.error.as_deref().unwrap_or("read"), d.note.as_deref().unwrap_or(""));
        }
        for g in &report.gpos {
            let cells: Vec<String> = g.cells.iter().map(|c| format!("{} {} {}", c.dc, c.label, c.detail)).collect();
            eprintln!("{} [{}]: {} {:?}", g.name, g.label, cells.join(" | "), g.notes);
        }
        eprintln!("scripts: {:?}", report.scripts.iter().map(|c| (&c.dc, c.label)).collect::<Vec<_>>());
        eprintln!("orphans: {:?}", report.orphans.iter().map(|o| (&o.dc, &o.folder)).collect::<Vec<_>>());

        check!(!report.pdc.is_empty(), "no PDC emulator was named");
        check!(report.unread().count() == 0, "a DC was not read: {:?}", report.unread().map(|d| (&d.name, &d.error)).collect::<Vec<_>>());
        let new = report.gpos.iter().find(|g| g.name == name).ok_or("the new GPO is not in the report")?;
        let on_pdc = new.cells.iter().find(|c| c.dc.eq_ignore_ascii_case(&report.pdc)).ok_or("no cell for the PDC")?;
        check!(on_pdc.state == crate::drift::State::InSync && on_pdc.reference, "on the PDC it is {} ({})", on_pdc.label, on_pdc.detail);
        check!(new.notes.is_empty(), "the new GPO has notes: {:?}", new.notes);
        check!(report.gpos.len() == gpos.len(), "{} GPOs in the report, {} in the directory", report.gpos.len(), gpos.len());
        Ok(())
    })
    .await;
}

/// Wrong passwords sent to the last DC show there and nowhere else; the
/// lockout they cause shows on all. With one DC, that DC is both.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn wrong_passwords_show_on_the_dc_that_got_them() {
    in_test_ou(async |server, conn, base_dn, ou| {
        let pso = unique("EasyDC test pso ");
        let result = lock_out(server, conn, base_dn, ou, &pso).await;
        if let Err(e) = ldap::delete_pso(conn, base_dn, &pso).await {
            eprintln!("could not delete the test PSO {pso}: {e}");
        }
        result
    })
    .await;
}

async fn lock_out(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, ou: &str, pso: &str) -> LdapResult<()> {
    use crate::lockouts::{self, OnDc};

    let (name, right) = (unique("ezl"), password());
    let user = ldap::NewUser {
        username: &name,
        first_name: "Test",
        last_name: &name,
        email: "",
        password: &right,
        profile: Default::default(),
        parent: ou,
        must_change: false,
    };
    ldap::create_user(conn, base_dn, &user).await?;
    let policy = ldap::PasswordPolicy { lockout_threshold: 3, lockout_minutes: 5, observation_minutes: 5, ..Default::default() };
    let settings = ldap::PsoSettings { name: pso, description: "Made by EasyDC's DC tests; safe to delete.", precedence: 76, policy };
    ldap::create_pso(conn, base_dn, &settings).await?;
    ldap::apply_pso(conn, base_dn, pso, &name).await?;

    /// Ask until every DC is as it should be: changes take a while to arrive.
    async fn until(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, name: &str, what: &str, done: impl Fn(&[OnDc]) -> bool) -> LdapResult<Vec<OnDc>> {
        let mut dcs = Vec::new();
        for _ in 0..40 {
            dcs = lockouts::read(server, conn, base_dn, name).await?.dcs;
            if done(&dcs) {
                return Ok(dcs);
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Err(format!("{what}: {dcs:?}"))
    }
    until(server, conn, base_dn, &name, "the new user is not on every DC", |d| !d.is_empty() && d.iter().all(|d| d.state == "open")).await?;

    let config = crate::fsmo::Partitions::read(conn, base_dn).await.config;
    let last = crate::health::load_dcs(conn, &config).await?.pop().ok_or("no DC is listed")?;
    let url = crate::replication::url_for_host(&server.ldap_url, &last.dns_host_name).ok_or("no address for the last DC")?;
    let dn = ldap::find_user_for_change(conn, base_dn, &name, &server.bind_dn).await?.dn;
    // The policy has to be there too, or the DC does not count.
    let mut there = ldap::connect_url(server, &url, None).await?;
    let mut applies = false;
    for _ in 0..40 {
        applies = lockouts::read(server, &mut there, base_dn, &name).await?.rules.is_some_and(|r| r.threshold == 3);
        if applies {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    check!(applies, "the test policy did not reach {}", last.name);
    let wrong = async || -> LdapResult<()> {
        let mut c = ldap::connect_only(server, &url, None).await?;
        let refused = c.simple_bind(&dn, "Not-the-password-1").await.map_err(ldap::ldap_err)?.rc;
        let _ = c.unbind().await;
        check!(refused == 49, "a wrong password got rc {refused}");
        Ok(())
    };

    wrong().await?;
    wrong().await?;
    let dcs = lockouts::read(server, conn, base_dn, &name).await?.dcs;
    let several = dcs.len() > 1;
    for d in &dcs {
        let (count, newest) = if d.name == last.name { (2, several) } else { (0, false) };
        check!(d.state == "open" && d.count == count && d.newest == newest && !d.over, "after two at {}: {d:?}", last.name);
        check!(d.last_bad.is_empty() == (count == 0), "the last one on {}: {d:?}", d.name);
    }

    wrong().await?;
    let dcs = until(server, conn, base_dn, &name, "the lockout is not on every DC", |d| d.iter().all(|d| d.state == "locked")).await?;
    check!(dcs.iter().all(|d| !d.locked_at.is_empty()), "no time of the lockout: {dcs:?}");

    // The unlock is copied to every DC, and the count is cleared on each, so
    // one more wrong password is the first again.
    let (_, left) = lockouts::unlock(server, conn, base_dn, &name).await?;
    check!(left.is_empty(), "not cleared everywhere: {left:?}");
    let clear = |d: &[OnDc]| d.iter().all(|d| d.state == "open" && d.count == 0);
    until(server, conn, base_dn, &name, "the unlock is not on every DC", clear).await?;
    wrong().await?;
    let dcs = lockouts::read(server, conn, base_dn, &name).await?.dcs;
    check!(dcs.iter().any(|d| d.name == last.name && d.state == "open" && d.count == 1), "one more after the unlock: {dcs:?}");

    // A password reset starts the counts again too, but does not unlock.
    let left = lockouts::start_again(server, conn, base_dn, &name).await;
    check!(left.is_empty(), "not started again everywhere: {left:?}");
    let dcs = lockouts::read(server, conn, base_dn, &name).await?.dcs;
    check!(clear(&dcs), "wrong passwords left after a reset: {dcs:?}");
    for _ in 0..3 {
        wrong().await?;
    }
    let locked = |d: &[OnDc]| d.iter().all(|d| d.state == "locked");
    until(server, conn, base_dn, &name, "the second lockout is not on every DC", locked).await?;
    let left = lockouts::start_again(server, conn, base_dn, &name).await;
    let dcs = lockouts::read(server, conn, base_dn, &name).await?.dcs;
    check!(left.is_empty() && locked(&dcs), "a reset unlocked the account: {left:?} {dcs:?}");
    let _ = there.unbind().await;
    Ok(())
}

/// A sudo rule from start to end, in OU=SUDOers. On a domain without sudo's
/// schema it is skipped, unless EASYDC_TEST_DC_SUDO is set, as CI does after
/// adding the schema to its DCs.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn a_sudo_rule_from_start_to_end() {
    use crate::sudo;
    in_test_ou(async |server, conn, base_dn, _ou| {
        let schema_dn = crate::fsmo::Partitions::read(conn, base_dn).await.schema;
        if !sudo::schema(conn, &schema_dn).await?.ready() {
            check!(std::env::var("EASYDC_TEST_DC_SUDO").is_err(), "EASYDC_TEST_DC_SUDO is set, but the DC has no sudo schema");
            eprintln!("skipped: the test DC has no sudo schema");
            return Ok(());
        }
        let had_place = sudo::place(conn, base_dn).await?.exists;
        let now = crate::health::now_unix();
        let dc = ldap::url_place(&server.ldap_url).0;
        let short = dc.split('.').next().unwrap_or(&dc).to_lowercase();
        let name = unique("EasyDC test sudo ");
        let input = sudo::Input {
            name: name.clone(),
            users: "Administrator\n%Domain Admins".into(),
            hosts: short.clone(),
            // Paths are case-sensitive, and so is the attribute that holds them.
            commands: "/usr/bin/id\n/usr/bin/ID".into(),
            no_password: true,
            ..Default::default()
        };
        let steps: LdapResult<()> = async {
            let mut rule = sudo::check(&input)?;
            let (hosts, unknown) = sudo::resolve_hosts(conn, base_dn, &rule.hosts).await?;
            check!(unknown.is_empty(), "the DC {short} is not found as a computer");
            check!(hosts.len() == 2 && hosts[0] == short && hosts[1].starts_with(&format!("{short}.")), "the DC by both names: {hosts:?}");
            rule.hosts = hosts;
            let named = sudo::look_up(conn, base_dn, &rule.users).await?;
            check!(named.iter().all(|n| n.found), "Administrator and Domain Admins are found: {named:?}");
            let dn = sudo::add(conn, base_dn, &rule).await?;
            let place = sudo::place(conn, base_dn).await?;
            check!(place.exists && place.readable, "OU=SUDOers lets computers read: {place:?}");

            let found = sudo::find(conn, base_dn, &dn, now).await?;
            check!(found.readable == Some(true), "computers may read the new rule, through the OU");
            check!(found.state == sudo::State::Active && found.no_password, "{:?}, no password {}", found.state, found.no_password);
            // Samba keeps a multi-valued attribute's values in no set order.
            let sorted = |v: &[String]| {
                let mut v = v.to_vec();
                v.sort();
                v
            };
            check!(sorted(&found.users) == ["%domain admins", "administrator"], "users {:?}", found.users);
            check!(sorted(&found.commands) == ["/usr/bin/ID", "/usr/bin/id"], "commands {:?}", found.commands);
            check!(sudo::list(conn, base_dn, now).await?.iter().any(|r| r.dn == dn), "the rule is listed");

            // A value EasyDC does not match to anyone is counted, not left out.
            let known = sudo::reaching_user(conn, base_dn, "Administrator", now).await?.not_matched;
            let mut by_number = rule.clone();
            by_number.users = vec!["#10001".into()];
            sudo::update(conn, &dn, &by_number).await?;
            let reaching = sudo::reaching_user(conn, base_dn, "Administrator", now).await?;
            check!(reaching.not_matched == known + 1, "a rule for #10001: {} not matched, {known} before", reaching.not_matched);

            // Samba takes Active Directory's form of a time, and the rule reads as ended.
            rule.not_after = Some(now - 3600);
            sudo::update(conn, &dn, &rule).await?;
            let ended = sudo::find(conn, base_dn, &dn, now).await?;
            check!(ended.state == sudo::State::Ended, "a rule past its end is {:?}", ended.state);

            sudo::turn_off(conn, &dn).await?;
            let off = sudo::find(conn, base_dn, &dn, now).await?;
            check!(off.state == sudo::State::TurnedOff && off.users.is_empty(), "turned off: {:?} {:?}", off.state, off.users);

            sudo::delete(conn, &dn).await?;
            check!(sudo::find(conn, base_dn, &dn, now).await.is_err(), "the deleted rule is still found");
            let admin = format!("CN=Administrator,CN=Users,{base_dn}");
            check!(sudo::find(conn, base_dn, &admin, now).await.is_err(), "a user is taken for a sudo rule");
            Ok(())
        }
        .await;
        // Whatever happened, leave no rule behind, and no OU this test made.
        let rule_dn = format!("CN={},{}", ldap::dn_escape(&name), sudo::ou_dn(base_dn));
        let _ = conn.delete(&rule_dn).await;
        if !had_place {
            let _ = conn.delete(&sudo::ou_dn(base_dn)).await;
        }
        steps
    })
    .await;
}

mod self_service;
