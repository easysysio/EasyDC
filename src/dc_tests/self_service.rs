//! Self-service on a real DC: an admin turning it on and giving its account
//! its rights, then people signing in, changing their password, details and
//! SSH keys, and being turned away.
//!
//! Each test makes its own limited account and users in its test OU. The
//! right to read password policies is given on the Password Settings
//! Container, outside the OU, and taken back at the end.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, Request, StatusCode},
    response::Response,
    Form, Router,
};
use tower_service::Service;

use super::{password, unique};
use crate::auth::CurrentUser;
use crate::delegation::{self, SELF_SERVICE_DETAILS, SELF_SERVICE_KEYS, SELF_SERVICE_POLICIES};
use crate::handlers::{ldap_mgmt, self_service as admin};
use crate::ldap::{self, LdapResult};
use crate::models::Server;
use crate::selfservice::{directory, pages, settings};
use crate::{db, AppState};

/// The server's id in the test database.
const ID: i64 = 1;
const REFUSED: &str = "The name or password is wrong, the account is locked, or it cannot use self-service.";
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMx3cztxfZws3D2qZY7NAdACIlIRrp/xEpV5/jPuT9Eb ann@laptop";

fn tera() -> Arc<tera::Tera> {
    let mut t = tera::Tera::new("templates/**/*.html").expect("templates parse");
    t.register_function("app_version", |_: &std::collections::HashMap<String, tera::Value>| {
        Ok(tera::Value::String("test".to_string()))
    });
    Arc::new(t)
}

/// An answer, read.
struct Answer {
    status: StatusCode,
    location: String,
    token: Option<String>,
    body: String,
}

async fn read(r: Response) -> Answer {
    let status = r.status();
    let location = r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let token = r
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.split_once('='))
        .map(|(_, t)| t.to_string())
        .filter(|t| !t.is_empty());
    let body = axum::body::to_bytes(r.into_body(), 1_000_000).await.unwrap_or_default();
    Answer { status, location, token, body: String::from_utf8_lossy(&body).into_owned() }
}

/// The self-service site, and EasyDC's own state for its admin page.
struct Setup {
    site: Router,
    state: AppState,
    /// The address requests come from: one per test, so their counts per
    /// address do not add up.
    from: SocketAddr,
    domain: String,
    netbios: String,
    limited: String,
    limited_password: String,
    people: String,
    keys: bool,
}

impl Setup {
    async fn send(&self, method: &str, path: &str, token: Option<&str>, form: &[(&str, &str)]) -> Answer {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("x-forwarded-proto", "https")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(t) = token {
            b = b.header(header::COOKIE, format!("{}={t}", crate::selfservice::session::COOKIE));
        }
        let mut request = b.body(Body::from(serde_urlencoded::to_string(form).unwrap())).unwrap();
        request.extensions_mut().insert(ConnectInfo(self.from));
        let mut site = self.site.clone();
        read(site.call(request).await.unwrap()).await
    }

    async fn sign_in(&self, name: &str, password: &str) -> Answer {
        self.send("POST", "/sign-in", None, &[("username", name), ("password", password)]).await
    }

    async fn save(&self, fields: &[(&str, &str)]) -> Answer {
        let fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        read(admin::save(State(self.state.clone()), HeaderMap::new(), CurrentUser("admin".into()), Path(ID), Form(fields)).await).await
    }

    async fn admin_page(&self) -> String {
        read(admin::page(State(self.state.clone()), HeaderMap::new(), Path(ID), Query(Default::default())).await).await.body
    }

    /// Leave the domain as it was: the right on the Password Settings
    /// Container is the only one outside the test OU.
    async fn clean_up(&self, conn: &mut ldap3::Ldap, base_dn: &str) {
        if let Ok(Some(account)) = settings::find_account(conn, base_dn, &self.limited).await {
            let container = format!("{},{base_dn}", ldap::PSO_CONTAINER);
            if let Err(e) = delegation::revoke_task_from_account(conn, &container, &account.sid, SELF_SERVICE_POLICIES).await {
                eprintln!("could not take the policies right back from {}: {e}", self.limited);
            }
        }
    }
}

async fn new_user(conn: &mut ldap3::Ldap, base_dn: &str, parent: &str, name: &str, password: &str, must_change: bool) -> LdapResult<()> {
    ldap::create_user(
        conn,
        base_dn,
        &ldap::NewUser {
            username: name,
            first_name: "Test",
            last_name: name,
            email: "",
            password,
            profile: Default::default(),
            parent,
            must_change,
        },
    )
    .await
}

async fn user(conn: &mut ldap3::Ldap, base_dn: &str, name: &str) -> LdapResult<directory::User> {
    directory::find_user(conn, base_dn, &format!("(sAMAccountName={})", ldap::ldap_escape(name)))
        .await?
        .ok_or_else(|| format!("no user {name}"))
}

async fn netbios(conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<String> {
    let config = crate::fsmo::Partitions::read(conn, base_dn).await.config;
    let filter = format!("(&(objectClass=crossRef)(nCName={}))", ldap::ldap_escape(base_dn));
    let (found, _) = conn
        .search(&format!("CN=Partitions,{config}"), ldap3::Scope::OneLevel, &filter, vec!["nETBIOSName"])
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    let e = found.into_iter().next().map(ldap3::SearchEntry::construct).ok_or("no crossRef for the domain")?;
    Ok(ldap::attr(&e, "nETBIOSName"))
}

/// The test database with the test DC as server [`ID`], a limited account
/// and an OU of people, and self-service turned on for them through
/// EasyDC's own page: refused at first for the rights it lacks, then given
/// them.
async fn turn_on(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, ou: &str, from: [u8; 4]) -> LdapResult<Setup> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.map_err(|e| e.to_string())?;
    db::init_tables(&pool).await.map_err(|e| e.to_string())?;
    sqlx::query("INSERT INTO servers (id, name, ldap_url, bind_dn, bind_password, skip_tls) VALUES (?, 'test DC', ?, ?, ?, ?)")
        .bind(ID)
        .bind(&server.ldap_url)
        .bind(&server.bind_dn)
        .bind(&server.bind_password)
        .bind(server.skip_tls)
        .execute(&pool)
        .await
        .map_err(|e| e.to_string())?;
    let tera = tera();
    let state = AppState { db: pool.clone(), tera: tera.clone(), tls: None };
    let site = pages::router(pages::SsState { db: pool, tera });

    let limited = unique("ezss");
    let limited_password = password();
    new_user(conn, base_dn, ou, &limited, &limited_password, false).await?;
    ldap::create_ou(conn, ou, "People", "Self-service test users").await?;
    let people = format!("OU=People,{ou}");
    let schema = crate::fsmo::Partitions::read(conn, base_dn).await.schema;
    let keys = crate::sshkey::ready(conn, &schema).await? && delegation::ssh_key_delegable(conn, base_dn).await;
    if !keys {
        check!(std::env::var("EASYDC_TEST_DC_SSH_KEYS").is_err(), "EASYDC_TEST_DC_SSH_KEYS is set, but the DC has no SSH key schema of EasyDC's");
        eprintln!("SSH keys are not tested: the test DC has no SSH key schema of EasyDC's");
    }
    let s = Setup {
        site,
        state,
        from: SocketAddr::from((from, 443)),
        domain: directory::dns_from_dn(base_dn),
        netbios: netbios(conn, base_dn).await?,
        limited,
        limited_password,
        people,
        keys,
    };

    let page = s.admin_page().await;
    check!(page.contains("Off") && page.contains(&s.people), "a new domain's page: {page}");
    let mut fields = vec![("account", s.limited.as_str()), ("password", s.limited_password.as_str()), ("ou", s.people.as_str()), ("enabled", "1")];
    if s.keys {
        fields.push(("ssh_keys", "1"));
    }
    // EasyDC's own account and a name nobody has are refused outright.
    let mine = s.save(&[("account", &server.bind_dn), ("password", "x"), ("ou", &s.people), ("enabled", "1")]).await;
    check!(mine.body.contains("EasyDC itself signs in as"), "EasyDC's own account: {}", mine.body);
    // In every form the account can be written in, one it has no user
    // principal name for too, as Samba's own Administrator.
    let own = settings::own_account(conn, base_dn, server).await?;
    for form in [format!("{}@{}", own.name, s.domain), format!("{}@{}", own.name, s.netbios), format!("{}\\{}", s.netbios, own.name), own.dn.clone()] {
        let found = settings::find_account(conn, base_dn, &form).await?;
        check!(found.is_some_and(|a| a.dn == own.dn), "{form} is not found as {}", own.dn);
    }
    let lost = Server { bind_dn: "nobody-at-all-here@example.com".into(), ..server.clone() };
    check!(settings::own_account(conn, base_dn, &lost).await.is_err(), "an account EasyDC cannot find is no error");
    let nobody = s.save(&[("account", "nobody-at-all-here"), ("password", "x"), ("enabled", "1")]).await;
    check!(nobody.body.contains("There is no user nobody-at-all-here"), "{}", nobody.body);
    let wrong = s.save(&[("account", &s.limited), ("password", "Not-its-password-1"), ("ou", &s.people), ("enabled", "1")]).await;
    check!(wrong.body.contains("is wrong"), "a wrong password for the account: {}", wrong.body);

    // The account has no rights yet: saved, but off.
    let first = s.save(&fields).await;
    check!(first.body.contains("Saved, but self-service is still off") && first.body.contains("Give it these rights"), "{}", first.body);
    let granted = read(admin::grant(State(s.state.clone()), HeaderMap::new(), CurrentUser("admin".into()), Path(ID)).await).await;
    check!(granted.location.ends_with("done=granted"), "grant: {} {}", granted.location, granted.body);
    let account = settings::find_account(conn, base_dn, &s.limited).await?.ok_or("the limited account is gone")?;
    let container = format!("{},{base_dn}", ldap::PSO_CONTAINER);
    let sids = vec![account.sid.clone()];
    check!(delegation::has_task(conn, &s.people, &sids, SELF_SERVICE_DETAILS).await?, "no details right on {}", s.people);
    check!(!s.keys || delegation::has_task(conn, &s.people, &sids, SELF_SERVICE_KEYS).await?, "no keys right on {}", s.people);
    check!(delegation::has_task(conn, &container, &sids, SELF_SERVICE_POLICIES).await?, "no policies right on the container");

    // An empty account and password keep the saved ones.
    let mut again: Vec<(&str, &str)> = fields.iter().filter(|(k, _)| *k != "account" && *k != "password").copied().collect();
    again.extend([("account", ""), ("password", "")]);
    let on = s.save(&again).await;
    check!(on.location.ends_with("done=on"), "turning it on: {} {}", on.location, on.body);
    let page = s.admin_page().await;
    check!(page.contains(">On<") && !page.contains("Give it these rights"), "the page once it is on: {page}");
    Ok(s)
}

#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn self_service_from_turning_it_on_to_turning_it_off() {
    super::in_test_ou(async |server, conn, base_dn, ou| {
        let server = Server { id: ID, ..server.clone() };
        let s = turn_on(&server, conn, base_dn, ou, [192, 0, 2, 11]).await?;
        let pso = unique("EasyDC test pso ");
        let result = people_use_it(&s, conn, base_dn, ou, &pso).await;
        let _ = ldap::delete_pso(conn, base_dn, &pso).await;
        s.clean_up(conn, base_dn).await;
        result
    })
    .await;
}

async fn people_use_it(s: &Setup, conn: &mut ldap3::Ldap, base_dn: &str, ou: &str, pso: &str) -> LdapResult<()> {
    let (ann, ann_pw) = (unique("ezann"), password());
    let (bob, bob_pw) = (unique("ezbob"), password());
    let (carol, carol_pw) = (unique("ezcar"), password());
    let (dave, dave_pw) = (unique("ezdav"), password());
    new_user(conn, base_dn, &s.people, &ann, &ann_pw, false).await?;
    new_user(conn, base_dn, &s.people, &bob, &bob_pw, true).await?;
    new_user(conn, base_dn, &s.people, &carol, &carol_pw, false).await?;
    new_user(conn, base_dn, ou, &dave, &dave_pw, false).await?;
    // A new password may be set at once (a domain keeps it a day by
    // default), but must still be 8 characters, so a short one is refused.
    let policy = ldap::PasswordPolicy { min_length: 8, complexity: true, ..Default::default() };
    ldap::create_pso(conn, base_dn, &ldap::PsoSettings { name: pso, description: "Made by EasyDC's DC tests; safe to delete.", precedence: 78, policy }).await?;
    ldap::apply_pso(conn, base_dn, pso, &ann).await?;
    let target = ldap::find_user_for_change(conn, base_dn, &carol, "").await?;
    ldap::set_user_enabled(conn, &target, false).await?;

    let page = s.send("GET", "/sign-in", None, &[]).await;
    check!(page.status == StatusCode::OK && page.body.contains(r#"action="/sign-in""#), "the sign-in page: {}", page.body);
    check!(page.body.contains(&format!("user@{}", s.domain)), "no example of a username: {}", page.body);

    // Turned away, all with the same words: a wrong password, a disabled
    // account, someone outside the OUs, the two bind accounts, nobody.
    let admin_name = "Administrator";
    for (name, pw) in [
        (ann.as_str(), "Not-the-password-1"),
        (carol.as_str(), carol_pw.as_str()),
        (dave.as_str(), dave_pw.as_str()),
        (s.limited.as_str(), s.limited_password.as_str()),
        (admin_name, "Not-the-password-1"),
        ("nobody-at-all-here", "Not-the-password-1"),
    ] {
        let a = s.sign_in(name, pw).await;
        check!(a.token.is_none() && a.body.contains(REFUSED), "{name} was not refused: {} {}", a.status, a.body);
    }

    // Ann signs in, in each form of her name.
    for name in [format!("{ann}@{}", s.domain), format!("{}\\{ann}", s.netbios)] {
        let a = s.sign_in(&name, &ann_pw).await;
        check!(a.token.is_some() && a.location == "/", "{name} could not sign in: {} {}", a.status, a.body);
    }
    let a = s.sign_in(&ann, &ann_pw).await;
    let token = a.token.ok_or_else(|| format!("ann could not sign in: {}", a.body))?;
    let t = Some(token.as_str());
    let home = s.send("GET", "/", t, &[]).await;
    check!(home.status == StatusCode::OK && home.body.contains(&ann), "ann's page: {}", home.body);
    check!(!s.keys || home.body.contains("You have no SSH keys"), "the keys card for a first key: {}", home.body);

    // Her details.
    let saved = s.send("POST", "/details", t, &[("phone", "+1 555 0100"), ("mobile", ""), ("office", "B2")]).await;
    check!(saved.location == "/?saved=details", "details: {} {}", saved.location, saved.body);
    let u = user(conn, base_dn, &ann).await?;
    check!(u.phone == "+1 555 0100" && u.office == "B2" && u.mobile.is_empty(), "details on the DC: {} {} {}", u.phone, u.office, u.mobile);
    let cleared = s.send("POST", "/details", t, &[("phone", ""), ("mobile", ""), ("office", "B2")]).await;
    check!(cleared.location == "/?saved=details", "clearing: {}", cleared.body);
    check!(user(conn, base_dn, &ann).await?.phone.is_empty(), "the phone was not cleared");
    let long = "1".repeat(65);
    let refused = s.send("POST", "/details", t, &[("phone", &long), ("mobile", ""), ("office", "")]).await;
    check!(refused.body.contains("at most 64"), "a phone too long: {}", refused.body);

    // Her password: the wrong current one, a new one that breaks no rule,
    // then a key, which this session may add right after.
    let new_pw = password();
    let wrong = s.send("POST", "/password", t, &[("old", "Not-the-password-1"), ("new", &new_pw), ("confirm", &new_pw)]).await;
    check!(wrong.body.contains(REFUSED), "a wrong current password: {}", wrong.body);
    let short = s.send("POST", "/password", t, &[("old", &ann_pw), ("new", "a"), ("confirm", "a")]).await;
    check!(short.body.contains("too short") && short.body.contains("at least 8 characters"), "a password breaking the rules: {}", short.body);
    let changed = s.send("POST", "/password", t, &[("old", &ann_pw), ("new", &new_pw), ("confirm", &new_pw)]).await;
    check!(changed.location == "/?changed=1", "the change: {} {}", changed.location, changed.body);
    let home = s.send("GET", "/?changed=1", t, &[]).await;
    check!(home.status == StatusCode::OK && home.body.contains("Your password was changed"), "after the change: {} {}", home.status, home.location);
    let limited = directory::domains(&s.state.db).await.into_iter().next().ok_or("no domain on")?.limited();
    let bind = directory::check_password(&limited, &limited.ldap_url, &u.dn, &new_pw).await?;
    check!(bind == directory::Bind::Right, "the new password does not work: {bind:?}");

    if s.keys {
        let added = s.send("POST", "/keys/add", t, &[("key", KEY), ("password", &new_pw)]).await;
        check!(added.location == "/?saved=key", "adding a key: {} {}", added.location, added.body);
        let keys = crate::sshkey::list(conn, &u.dn).await?;
        let fp = keys.first().map(|k| k.fingerprint.clone()).ok_or("the key is not on the DC")?;
        let home = s.send("GET", "/", t, &[]).await;
        check!(home.body.contains(&fp) && home.body.contains("ann@laptop"), "the key on her page: {}", home.body);
        let twice = s.send("POST", "/keys/add", t, &[("key", KEY), ("password", &new_pw)]).await;
        check!(twice.body.contains("already has that key"), "the same key twice: {}", twice.body);
        let bad = s.send("POST", "/keys/add", t, &[("key", KEY), ("password", "Not-the-password-1")]).await;
        check!(bad.body.contains("The password is wrong"), "a key with a wrong password: {}", bad.body);

        // Another session, signed in after the change: no key for the hour
        // the old password still works.
        let other = s.sign_in(&ann, &new_pw).await.token.ok_or("ann could not sign in again")?;
        let closed = s.send("POST", "/keys/add", Some(&other), &[("key", KEY), ("password", &new_pw)]).await;
        check!(closed.body.contains("less than an hour ago"), "a key in the hour after a change: {}", closed.body);

        let removed = s.send("POST", "/keys/remove", t, &[("fingerprint", &fp)]).await;
        check!(removed.location == "/?saved=key_removed", "removing the key: {}", removed.body);
        check!(crate::sshkey::list(conn, &u.dn).await?.is_empty(), "the key is still on the DC");
    }

    let out = s.send("POST", "/sign-out", t, &[]).await;
    check!(out.location == "/sign-in?out=1", "signing out: {}", out.location);
    let gone = s.send("GET", "/", t, &[]).await;
    check!(gone.location == "/sign-in?ended=1", "a session after signing out: {}", gone.location);

    // Bob must change his password when he first signs in.
    let first = s.sign_in(&bob, &bob_pw).await;
    check!(first.token.is_none() && first.body.contains(r#"action="/sign-in/change""#), "bob's first sign-in: {}", first.body);
    let bob_new = password();
    let changed = s.send("POST", "/sign-in/change", None, &[("username", &bob), ("old", &bob_pw), ("new", &bob_new), ("confirm", &bob_new)]).await;
    check!(changed.location == "/?changed=1", "bob's change: {} {}", changed.location, changed.body);
    let bob_token = changed.token.ok_or("bob was not signed in after the change")?;
    check!(s.send("GET", "/", Some(&bob_token), &[]).await.status == StatusCode::OK, "bob's page");

    admins_only_when_allowed(s, conn, base_dn, pso).await?;

    // An admin adds an OU the account has no rights in yet: it stays on.
    ldap::create_ou(conn, ou, "Contractors", "Self-service test users").await?;
    let contractors = format!("OU=Contractors,{ou}");
    let mut fields = vec![("account", ""), ("password", ""), ("ou", s.people.as_str()), ("ou", contractors.as_str()), ("enabled", "1")];
    if s.keys {
        fields.push(("ssh_keys", "1"));
    }
    let bob_token = s.sign_in(&bob, &bob_new).await.token.ok_or("bob could not sign in again")?;
    let edited = s.save(&fields).await;
    check!(edited.body.contains("Saved. Self-service stays on, but"), "adding an OU without rights: {}", edited.body);
    check!(s.send("GET", "/", Some(&bob_token), &[]).await.status == StatusCode::OK, "bob was signed out by the edit");
    let granted = read(admin::grant(State(s.state.clone()), HeaderMap::new(), CurrentUser("admin".into()), Path(ID)).await).await;
    check!(granted.location.ends_with("done=granted"), "grant on both: {} {}", granted.location, granted.body);
    check!(!s.admin_page().await.contains("Take these rights away"), "rights that are needed are offered to be taken away");

    // The OU is renamed on the OUs page: its people stay in.
    let form = ldap_mgmt::RenameOuForm { ou_dn: s.people.clone(), new_name: "Staff, all".into() };
    let _ = ldap_mgmt::ou_rename(State(s.state.clone()), CurrentUser("admin".into()), Path(ID), Form(form)).await;
    let now = settings::load(&s.state.db, ID).await.ok_or("no settings")?;
    let staff = now.ous.iter().find(|o| o.contains("Staff")).cloned().ok_or_else(|| format!("the renamed OU is not followed: {:?}", now.ous))?;
    check!(s.send("GET", "/", Some(&bob_token), &[]).await.status == StatusCode::OK, "bob was signed out by the rename");
    check!(s.sign_in(&bob, &bob_new).await.token.is_some(), "bob cannot sign in after the rename");
    // Renamed by something else, the page says so.
    ldap::rename_ou(conn, &contractors, "Externals").await?;
    let page = s.admin_page().await;
    check!(page.contains("No longer in the domain") && page.contains("On<"), "an OU renamed elsewhere: {page}");
    let externals = format!("OU=Externals,{ou}");

    // Without that OU and without SSH keys, the account has rights to spare.
    let fewer = s.save(&[("account", ""), ("password", ""), ("ou", &staff), ("enabled", "1")]).await;
    check!(fewer.location.ends_with("done=on"), "fewer rights: {} {}", fewer.location, fewer.body);
    let page = s.admin_page().await;
    check!(page.contains("Take these rights away") && page.contains(&externals), "the rights left are not shown: {page}");
    let revoked = read(admin::revoke(State(s.state.clone()), HeaderMap::new(), CurrentUser("admin".into()), Path(ID)).await).await;
    check!(revoked.location.ends_with("done=revoked"), "revoke: {} {}", revoked.location, revoked.body);
    let account = settings::find_account(conn, base_dn, &s.limited).await?.ok_or("the limited account is gone")?;
    let left = delegation::self_service_rights(conn, base_dn, &account.sid).await?;
    let mut kept: Vec<&str> = left.iter().map(|(_, task)| *task).collect();
    kept.sort();
    check!(kept == [SELF_SERVICE_DETAILS, SELF_SERVICE_POLICIES], "rights after taking the rest away: {left:?}");
    check!(!s.admin_page().await.contains("Take these rights away"), "still offered after taking them");

    // Turned off: everyone is signed out.
    let off = s.save(&[("account", ""), ("password", ""), ("ou", &staff)]).await;
    check!(off.location.ends_with("done=off"), "turning it off: {} {}", off.location, off.body);
    check!(s.send("GET", "/", Some(&bob_token), &[]).await.location == "/sign-in?ended=1", "bob is still signed in");
    let closed = s.send("GET", "/sign-in", None, &[]).await;
    check!(closed.body.contains("not turned on here"), "the site once it is off: {}", closed.body);
    Ok(())
}

/// A member of an admin group is refused, until the settings allow admins:
/// then the password and details, never SSH keys. EasyDC's own account and
/// krbtgt stay refused, and taking the leave back signs admins out.
async fn admins_only_when_allowed(s: &Setup, conn: &mut ldap3::Ldap, base_dn: &str, pso: &str) -> LdapResult<()> {
    let (adm, adm_pw) = (unique("ezadm"), password());
    new_user(conn, base_dn, &s.people, &adm, &adm_pw, false).await?;
    ldap::apply_pso(conn, base_dn, pso, &adm).await?;
    ldap::add_group_member(conn, base_dn, "Print Operators", &adm).await?;
    let a = s.sign_in(&adm, &adm_pw).await;
    check!(a.token.is_none() && a.body.contains(REFUSED), "an admin was let in: {}", a.body);

    let mut fields = vec![("account", ""), ("password", ""), ("ou", s.people.as_str()), ("enabled", "1")];
    if s.keys {
        fields.push(("ssh_keys", "1"));
    }
    let mut with_admins = fields.clone();
    with_admins.push(("admins", "1"));
    let saved = s.save(&with_admins).await;
    check!(saved.location.ends_with("done=on"), "allowing admins: {} {}", saved.location, saved.body);
    check!(s.admin_page().await.contains(r#"id="ssAdmins" checked"#), "the box is not ticked");

    let a = s.sign_in(&adm, &adm_pw).await;
    let token = a.token.ok_or_else(|| format!("an allowed admin could not sign in: {}", a.body))?;
    let t = Some(token.as_str());
    let home = s.send("GET", "/", t, &[]).await;
    check!(home.status == StatusCode::OK && home.body.contains(&adm) && !home.body.contains("SSH keys"), "an admin's page: {}", home.body);
    let new_pw = password();
    let changed = s.send("POST", "/password", t, &[("old", &adm_pw), ("new", &new_pw), ("confirm", &new_pw)]).await;
    check!(changed.location == "/?changed=1", "an admin's change: {} {}", changed.location, changed.body);
    let key = s.send("POST", "/keys/add", t, &[("key", KEY), ("password", &new_pw)]).await;
    check!(key.location == "/", "adding a key to an admin: {} {}", key.location, key.body);
    if s.keys {
        let dn = user(conn, base_dn, &adm).await?.dn;
        check!(crate::sshkey::list(conn, &dn).await?.is_empty(), "an admin was given a key");
    }
    let krbtgt = s.sign_in("krbtgt", "Not-the-password-1").await;
    check!(krbtgt.token.is_none() && krbtgt.body.contains(REFUSED), "krbtgt: {}", krbtgt.body);

    let saved = s.save(&fields).await;
    check!(saved.location.ends_with("done=on"), "refusing admins again: {} {}", saved.location, saved.body);
    check!(s.send("GET", "/", t, &[]).await.location == "/sign-in?ended=1", "the admin is still signed in");
    let a = s.sign_in(&adm, &new_pw).await;
    check!(a.token.is_none() && a.body.contains(REFUSED), "an admin was let in again: {}", a.body);
    Ok(())
}

/// Wrong passwords sent all at once, for an account a policy locks after
/// three: two reach the DC, the rest wait, and the account is not locked.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn wrong_passwords_sent_at_once_lock_nobody() {
    super::in_test_ou(async |server, conn, base_dn, ou| {
        let server = Server { id: ID, ..server.clone() };
        let s = turn_on(&server, conn, base_dn, ou, [192, 0, 2, 12]).await?;
        let pso = unique("EasyDC test pso ");
        let result = burst(&s, conn, base_dn, &pso).await;
        if let Err(e) = ldap::delete_pso(conn, base_dn, &pso).await {
            eprintln!("could not delete the test PSO {pso}: {e}");
        }
        s.clean_up(conn, base_dn).await;
        result
    })
    .await;
}

async fn burst(s: &Setup, conn: &mut ldap3::Ldap, base_dn: &str, pso: &str) -> LdapResult<()> {
    let (ann, ann_pw) = (unique("ezann"), password());
    new_user(conn, base_dn, &s.people, &ann, &ann_pw, false).await?;
    let policy = ldap::PasswordPolicy { lockout_threshold: 3, lockout_minutes: 5, observation_minutes: 5, ..Default::default() };
    ldap::create_pso(conn, base_dn, &ldap::PsoSettings { name: pso, description: "Made by EasyDC's DC tests; safe to delete.", precedence: 77, policy }).await?;
    ldap::apply_pso(conn, base_dn, pso, &ann).await?;

    let mut running = tokio::task::JoinSet::new();
    for i in 0..8 {
        let site = s.site.clone();
        let form = serde_urlencoded::to_string([("username", ann.as_str()), ("password", &format!("Wrong-{i}-pass!"))]).unwrap();
        let from = SocketAddr::from(([198, 51, 100, i as u8 + 1], 443));
        running.spawn(async move {
            let mut site = site;
            let mut request = Request::builder()
                .method("POST")
                .uri("/sign-in")
                .header("x-forwarded-proto", "https")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(from));
            read(site.call(request).await.unwrap()).await.body
        });
    }
    let mut waited = 0;
    while let Some(body) = running.join_next().await {
        let body = body.map_err(|e| e.to_string())?;
        if body.contains("Too many wrong passwords") {
            waited += 1;
        } else {
            check!(body.contains(REFUSED), "an answer to a wrong password: {body}");
        }
    }
    let u = user(conn, base_dn, &ann).await?;
    check!(!u.locked, "ann was locked out, with {} wrong passwords on the DC", u.bad_pwd_count);
    check!(u.bad_pwd_count <= 2, "{} wrong passwords reached the DC", u.bad_pwd_count);
    check!(waited >= 6, "only {waited} of 8 were told to wait");
    // And the right password, now, is not tried either: the person is
    // paused, not locked out.
    let paused = s.sign_in(&ann, &ann_pw).await;
    check!(paused.body.contains("Too many wrong passwords"), "the right password while paused: {}", paused.body);

    // The help desk resets it: the pause is over, here and on the DC.
    let reset_pw = password();
    let form = ldap_mgmt::ResetPasswordForm { password: reset_pw.clone(), force_change: None };
    let _ = ldap_mgmt::reset_password(State(s.state.clone()), CurrentUser("admin".into()), Path((ID, ann.clone())), Query(Default::default()), Form(form)).await;
    let u = user(conn, base_dn, &ann).await?;
    check!(u.bad_pwd_count == 0, "{} wrong passwords on the DC after a reset", u.bad_pwd_count);
    let a = s.sign_in(&ann, &reset_pw).await;
    check!(a.token.is_some(), "ann is still paused after a reset: {}", a.body);

    // And so when they unlock it.
    for _ in 0..2 {
        s.sign_in(&ann, "Not-the-password-1").await;
    }
    let paused = s.sign_in(&ann, &reset_pw).await;
    check!(paused.body.contains("Too many wrong passwords"), "after two more: {}", paused.body);
    let _ = ldap_mgmt::unlock_user(State(s.state.clone()), CurrentUser("admin".into()), Path((ID, ann.clone())), Query(Default::default())).await;
    let a = s.sign_in(&ann, &reset_pw).await;
    check!(a.token.is_some(), "ann is still paused after an unlock: {}", a.body);
    Ok(())
}

/// The attributes the DC would let self-service's account write on `dn`.
async fn may_write(limited: &Server, dn: &str) -> LdapResult<Vec<String>> {
    let (mut conn, _) = ldap::open_new(limited).await?;
    let (found, _) = conn
        .search(dn, ldap3::Scope::Base, "(objectClass=*)", vec!["allowedAttributesEffective"])
        .await
        .map_err(ldap::ldap_err)?
        .success()
        .map_err(ldap::ldap_err)?;
    let e = found.into_iter().next().map(ldap3::SearchEntry::construct).ok_or("the account cannot see that user")?;
    Ok(e.attrs.get("allowedAttributesEffective").cloned().unwrap_or_default())
}

/// The built-in Users container, which is not an OU, can be chosen. The
/// person and the rights made in it are taken away at the end.
#[tokio::test]
#[ignore = "needs a test DC: set EASYDC_TEST_DC"]
async fn people_in_the_users_container_may_use_it() {
    super::in_test_ou(async |server, conn, base_dn, ou| {
        let server = Server { id: ID, ..server.clone() };
        let s = turn_on(&server, conn, base_dn, ou, [192, 0, 2, 13]).await?;
        let eve = unique("ezeve");
        let users = format!("CN=Users,{base_dn}");
        let result = in_users(&s, conn, base_dn, &users, &eve).await;
        if let Ok(u) = user(conn, base_dn, &eve).await
            && let Err(e) = conn.delete(&u.dn).await.map_err(ldap::ldap_err).and_then(|r| r.success().map_err(ldap::ldap_err))
        {
            eprintln!("could not delete {}: {e}", u.dn);
        }
        if let Ok(Some(account)) = settings::find_account(conn, base_dn, &s.limited).await {
            for key in [SELF_SERVICE_DETAILS, SELF_SERVICE_KEYS] {
                if let Err(e) = delegation::revoke_task_from_account(conn, &users, &account.sid, key).await {
                    eprintln!("could not take {key} back on {users}: {e}");
                }
            }
        }
        s.clean_up(conn, base_dn).await;
        result
    })
    .await;
}

async fn in_users(s: &Setup, conn: &mut ldap3::Ldap, base_dn: &str, users: &str, eve: &str) -> LdapResult<()> {
    let eve_pw = password();
    new_user(conn, base_dn, users, eve, &eve_pw, false).await?;
    let refused = s.sign_in(eve, &eve_pw).await;
    check!(refused.token.is_none() && refused.body.contains(REFUSED), "eve, before Users is chosen: {}", refused.body);

    let page = s.admin_page().await;
    check!(page.contains(&format!("value=\"{users}\"")) && page.contains("Users (built-in container)"), "Users is not offered: {page}");
    let mut fields = vec![("account", ""), ("password", ""), ("ou", users), ("enabled", "1")];
    if s.keys {
        fields.push(("ssh_keys", "1"));
    }
    let saved = s.save(&fields).await;
    check!(saved.body.contains("Saved. Self-service stays on, but"), "choosing Users: {} {}", saved.location, saved.body);
    let granted = read(admin::grant(State(s.state.clone()), HeaderMap::new(), CurrentUser("admin".into()), Path(ID)).await).await;
    check!(granted.location.ends_with("done=granted"), "grant on Users: {} {}", granted.location, granted.body);
    let page = s.admin_page().await;
    check!(!page.contains("Give it these rights"), "rights still missing on Users: {page}");

    let a = s.sign_in(eve, &eve_pw).await;
    let token = a.token.ok_or_else(|| format!("eve could not sign in: {}", a.body))?;
    let done = s.send("POST", "/details", Some(&token), &[("phone", "+1 555 0199"), ("mobile", ""), ("office", "")]).await;
    check!(done.location == "/?saved=details", "eve's details: {} {}", done.location, done.body);
    check!(user(conn, base_dn, eve).await?.phone == "+1 555 0199", "eve's phone was not saved");

    // Users also holds the domain's own accounts: still refused.
    for (name, pw) in [("Administrator", "Not-the-password-1"), ("krbtgt", "Not-the-password-1"), ("Guest", "Not-the-password-1")] {
        let a = s.sign_in(name, pw).await;
        check!(a.token.is_none() && a.body.contains(REFUSED), "{name} was not refused: {}", a.body);
    }

    // What the account may write there, on a person and on an admin.
    let limited = directory::domains(&s.state.db).await.into_iter().next().ok_or("no domain on")?.limited();
    let on_eve = may_write(&limited, &user(conn, base_dn, eve).await?.dn).await?;
    check!(on_eve.iter().any(|a| a.eq_ignore_ascii_case("telephoneNumber")), "what it may write on eve: {on_eve:?}");
    check!(!on_eve.iter().any(|a| a.eq_ignore_ascii_case("userAccountControl")), "it may write too much on eve: {on_eve:?}");
    // The rights reach admins too, as the page and the guide say; only these.
    let on_admin = may_write(&limited, &user(conn, base_dn, "Administrator").await?.dn).await?;
    let given = ["telephoneNumber", "mobile", "physicalDeliveryOfficeName", "sshPublicKey", "objectClass"];
    let more: Vec<_> = on_admin.iter().filter(|a| !given.iter().any(|g| g.eq_ignore_ascii_case(a))).collect();
    check!(more.is_empty(), "it may write more than its tasks on Administrator: {more:?}");
    Ok(())
}
