//! The Self-service page of a domain: whether its users may use the
//! self-service site, with which limited account, and in which OUs. Only an
//! admin may change it.

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use serde::{Deserialize, Serialize};
use tera::Context;

use super::ldap_mgmt::get_server;
use crate::{
    auth::CurrentUser,
    db,
    fsmo::Partitions,
    ldap,
    models::Server,
    selfservice::settings::{self, Choice, Settings},
    AppState,
};

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Done {
    done: String,
}

/// The form as it was sent, to show it again with what is wrong. Never the password.
#[derive(Serialize, Default)]
struct FormView {
    enabled: bool,
    account: String,
    ous: Vec<String>,
    ssh_keys: bool,
    admins: bool,
}

fn done_message(d: &Done) -> Option<&'static str> {
    match d.done.as_str() {
        "on" => Some("Saved. Self-service is on for this domain."),
        "off" => Some("Saved. Self-service is off for this domain."),
        "granted" => Some("The account was given its rights. You can turn self-service on now."),
        "revoked" => Some("The rights self-service no longer needs were taken away from its account."),
        _ => None,
    }
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Query(d): Query<Done>) -> Response {
    match get_server(&state, id).await {
        None => Redirect::to("/").into_response(),
        Some(server) => render(&state, &headers, &server, None, done_message(&d).map(str::to_string), None).await,
    }
}

/// Where people open self-service, from the address EasyDC was reached at.
fn site(headers: &HeaderMap) -> Option<String> {
    let port = crate::selfservice::listening()?;
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:[]".contains(c)))
        .unwrap_or("this-server");
    Some(crate::selfservice::site_address(host, port))
}

/// The link to self-service on EasyDC's own sign-in page: once it is on for
/// a domain, and only where its address is known. Behind a reverse proxy, or
/// with EasyDC's HTTPS off, it is the proxy's, which EasyDC cannot know.
pub async fn sign_in_link(state: &AppState, headers: &HeaderMap) -> Option<String> {
    if state.tls.is_none() || !direct(headers) || crate::selfservice::directory::domains(&state.db).await.is_empty() {
        return None;
    }
    site(headers)
}

/// Whether the browser reached EasyDC itself, by a name it sent. EasyDC sets
/// X-Forwarded-Proto on its own HTTPS, so that one says nothing.
fn direct(headers: &HeaderMap) -> bool {
    headers.contains_key(header::HOST) && !["x-forwarded-for", "x-forwarded-host", "forwarded"].iter().any(|h| headers.contains_key(*h))
}

async fn render(
    state: &AppState,
    headers: &HeaderMap,
    server: &Server,
    form: Option<FormView>,
    done: Option<String>,
    flash_error: Option<String>,
) -> Response {
    let saved = settings::load(&state.db, server.id).await;
    let mut ctx = Context::new();
    ctx.insert("server", server);
    ctx.insert("site", &site(headers));
    ctx.insert("ldaps", &server.ldap_url.to_ascii_lowercase().starts_with("ldaps://"));
    let loaded: Result<(), String> = async {
        let (mut conn, base_dn) = ldap::open_after(server, flash_error.as_deref()).await?;
        let places = settings::places(&mut conn, &base_dn).await?;
        ctx.insert("ous", &places);
        let schema = Partitions::read(&mut conn, &base_dn).await.schema;
        let in_schema = crate::sshkey::ready(&mut conn, &schema).await.unwrap_or(false);
        let foreign = in_schema && !crate::delegation::ssh_key_delegable(&mut conn, &base_dn).await;
        ctx.insert("keys_ready", &(in_schema && !foreign));
        ctx.insert("keys_foreign", &foreign);
        if let Some(s) = &saved {
            match settings::find_account(&mut conn, &base_dn, &s.bind_dn).await? {
                Some(account) => {
                    ctx.insert("account_name", &account.name);
                    let (here, gone) = settings::still_there(s, &places);
                    ctx.insert("gone", &gone);
                    // With an OU gone, what is needed is not known until the admin says where it went.
                    if gone.is_empty() {
                        ctx.insert("unneeded", &settings::unneeded_rights(&mut conn, &base_dn, s, &account).await?);
                    }
                    if !here.ous.is_empty() {
                        let missing = settings::missing_rights(&mut conn, &base_dn, &here, &account).await?;
                        ctx.insert("missing_any", &missing.any());
                        ctx.insert("missing", &missing);
                    }
                }
                None => ctx.insert("account_gone", &true),
            }
        }
        Ok(())
    }
    .await;
    let form = form.unwrap_or_else(|| match &saved {
        Some(s) => FormView { enabled: s.enabled, account: String::new(), ous: s.ous.clone(), ssh_keys: s.ssh_keys, admins: s.admins },
        None => FormView::default(),
    });
    ctx.insert("form", &form);
    if let Some(s) = &saved {
        ctx.insert("saved", s);
        ctx.insert("changed_at", &crate::replication::utc(s.changed_at));
        if s.enabled
            && let Some(why) = s.not_serving(server)
        {
            ctx.insert("not_serving", why);
        }
    }
    if let Some(done) = done {
        ctx.insert("done", &done);
    }
    if let Some(e) = flash_error.or(loaded.err()) {
        ctx.insert("error", &e);
    }
    Html(crate::access::render(&state.tera, "self_service.html", &ctx)).into_response()
}

/// The form's fields. The OUs are ticked boxes, one `ou` each.
fn choice(fields: &[(String, String)]) -> Choice {
    let one = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).unwrap_or_default();
    Choice {
        enabled: !one("enabled").is_empty(),
        account: one("account"),
        password: one("password"),
        ous: fields.iter().filter(|(k, v)| k == "ou" && !v.trim().is_empty()).map(|(_, v)| v.clone()).collect(),
        ssh_keys: !one("ssh_keys").is_empty(),
        admins: !one("admins").is_empty(),
    }
}

pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    CurrentUser(actor): CurrentUser,
    Path(id): Path<i64>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let c = choice(&fields);
    let saved = settings::load(&state.db, id).await;
    // An empty account keeps the saved one.
    let c = match (&saved, c.account.trim().is_empty()) {
        (Some(s), true) => Choice { account: s.bind_dn.clone(), ..c },
        _ => c,
    };
    let checked: Result<settings::Checked, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        settings::check(&mut conn, &base_dn, &server, saved.as_ref(), &c).await
    }
    .await;
    let checked = match (checked, &saved) {
        // Turning it off always works, even when the domain cannot be
        // reached or the account is no longer safe: only the other changes
        // wait for the checks.
        (Err(e), Some(s)) if !c.enabled && s.enabled => Ok(settings::Checked {
            settings: Settings { enabled: false, ..s.clone() },
            not_on: Some(format!("Your other changes were not saved: {e}")),
        }),
        (checked, _) => checked,
    };
    let result = match checked {
        Ok(checked) => {
            let s = Settings { changed_by: actor.clone(), changed_at: db::unix_now(), ..checked.settings };
            // Admins who are signed in go when they are no longer allowed.
            let admins_out = saved.as_ref().is_some_and(|was| was.admins) && !s.admins;
            let saved = settings::save(&state.db, &s).await.map_err(|e| e.to_string());
            if saved.is_ok() && (!s.enabled || admins_out) {
                crate::selfservice::session::end_all(&state.db, id).await;
            }
            saved.map(|_| (s, checked.not_on))
        }
        Err(e) => Err(e),
    };
    let target = match &result {
        Ok((s, _)) => format!(
            "{} for {} OU(s){}{}",
            s.bind_dn,
            s.ous.len(),
            if s.admins { ", admins allowed" } else { "" },
            if s.enabled { ", on" } else { ", off" }
        ),
        Err(_) => c.account.trim().to_string(),
    };
    db::log_action(&state.db, &actor, "selfservice.settings", &target, Some(id), &result.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    match result {
        Ok((s, None)) => Redirect::to(&format!("/servers/{id}/self-service?done={}", if s.enabled { "on" } else { "off" })).into_response(),
        Ok((s, Some(why))) => {
            let said = if s.enabled {
                format!("Saved. Self-service stays on, but: {why}")
            } else if c.enabled {
                format!("Saved, but self-service is still off: {why}")
            } else {
                format!("Self-service is off. {why}")
            };
            render(&state, &headers, &server, None, None, Some(said)).await
        }
        Err(e) => {
            let form = FormView { enabled: c.enabled, account: c.account.clone(), ous: c.ous.clone(), ssh_keys: c.ssh_keys, admins: c.admins };
            render(&state, &headers, &server, Some(form), None, Some(e)).await
        }
    }
}

/// Give the saved account self-service's tasks on the saved OUs.
pub async fn grant(State(state): State<AppState>, headers: HeaderMap, CurrentUser(actor): CurrentUser, Path(id): Path<i64>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let Some(s) = settings::load(&state.db, id).await else {
        return Redirect::to(&format!("/servers/{id}/self-service")).into_response();
    };
    let result: Result<Vec<String>, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let account = settings::find_account(&mut conn, &base_dn, &s.bind_dn)
            .await?
            .ok_or_else(|| format!("The account {} is no longer in the domain. Choose another and save.", s.bind_dn))?;
        let (here, _) = settings::still_there(&s, &settings::places(&mut conn, &base_dn).await?);
        settings::grant(&mut conn, &base_dn, &here, &account).await
    }
    .await;
    let target = match &result {
        Ok(ous) => format!("{} on {}", s.bind_dn, ous.join("; ")),
        Err(_) => s.bind_dn.clone(),
    };
    db::log_action(&state.db, &actor, "selfservice.grant", &target, Some(id), &result.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    match result {
        Ok(_) => Redirect::to(&format!("/servers/{id}/self-service?done=granted")).into_response(),
        Err(e) => render(&state, &headers, &server, None, None, Some(e)).await,
    }
}

/// Take away the rights the saved account has and self-service no longer needs.
pub async fn revoke(State(state): State<AppState>, headers: HeaderMap, CurrentUser(actor): CurrentUser, Path(id): Path<i64>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let Some(s) = settings::load(&state.db, id).await else {
        return Redirect::to(&format!("/servers/{id}/self-service")).into_response();
    };
    let result: Result<Vec<String>, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let account = settings::find_account(&mut conn, &base_dn, &s.bind_dn)
            .await?
            .ok_or_else(|| format!("The account {} is no longer in the domain.", s.bind_dn))?;
        let (_, gone) = settings::still_there(&s, &settings::places(&mut conn, &base_dn).await?);
        if !gone.is_empty() {
            return Err("Nothing was taken away: an OU chosen for self-service is no longer there. Choose the OUs again and save first.".to_string());
        }
        settings::revoke_unneeded(&mut conn, &base_dn, &s, &account).await
    }
    .await;
    let target = match &result {
        Ok(taken) => format!("{}: {}", s.bind_dn, taken.join("; ")),
        Err(_) => s.bind_dn.clone(),
    };
    db::log_action(&state.db, &actor, "selfservice.revoke", &target, Some(id), &result.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    match result {
        Ok(_) => Redirect::to(&format!("/servers/{id}/self-service?done=revoked")).into_response(),
        Err(e) => render(&state, &headers, &server, None, None, Some(e)).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tera() -> tera::Tera {
        let mut t = tera::Tera::new("templates/**/*.html").expect("templates parse");
        t.register_function("app_version", |_: &std::collections::HashMap<String, tera::Value>| {
            Ok(tera::Value::String("test".to_string()))
        });
        t
    }

    fn server() -> Server {
        Server {
            id: 4,
            name: "LAB".into(),
            ldap_url: "ldaps://dc1.lab.test".into(),
            bind_dn: "CN=Administrator".into(),
            bind_password: "x".into(),
            skip_tls: true,
        }
    }

    #[test]
    fn the_sign_in_link_is_only_for_who_reached_easydc_itself() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            pairs.iter().map(|(k, v)| (header::HeaderName::from_static(k), header::HeaderValue::from_static(v))).collect::<HeaderMap>()
        };
        assert!(direct(&h(&[("host", "dc.example.com:3000"), ("x-forwarded-proto", "https")])), "EasyDC's own HTTPS");
        assert!(!direct(&h(&[("host", "easydc:3000"), ("x-forwarded-for", "192.0.2.1")])));
        assert!(!direct(&h(&[("host", "easydc:3000"), ("x-forwarded-host", "dc.example.com")])));
        assert!(!direct(&h(&[])));
        let page = |link: Option<&str>| {
            let mut c = Context::new();
            if let Some(l) = link {
                c.insert("self_service", l);
            }
            tera().render("login.html", &c).unwrap()
        };
        assert!(page(Some("https://dc.example.com:4000/")).contains(r#"href="https:&#x2F;&#x2F;dc.example.com:4000&#x2F;""#));
        assert!(!page(None).contains("Self-service"));
    }

    #[test]
    fn admins_are_left_out_unless_their_box_is_ticked() {
        assert!(!choice(&[("enabled".into(), "1".into())]).admins);
        assert!(choice(&[("admins".into(), "1".into())]).admins);
        let html = render(|_| {});
        assert!(html.contains(r#"name="admins" value="1" id="ssAdmins" aria-describedby"#), "not ticked");
        let html = render(|c| c.insert("form", &FormView { admins: true, ..Default::default() }));
        assert!(html.contains(r#"id="ssAdmins" checked"#));
    }

    fn ous() -> Vec<ldap::LdapOuNode> {
        vec![
            ldap::LdapOuNode { dn: "OU=Staff,DC=lab,DC=test".into(), name: "Staff".into(), description: String::new(), depth: 0 },
            ldap::LdapOuNode { dn: "OU=Sales,OU=Staff,DC=lab,DC=test".into(), name: "Sales".into(), description: String::new(), depth: 1 },
        ]
    }

    fn render(extra: impl FnOnce(&mut Context)) -> String {
        let mut c = Context::new();
        c.insert("server", &server());
        c.insert("ldaps", &true);
        c.insert("ous", &ous());
        c.insert("keys_ready", &true);
        c.insert("form", &FormView::default());
        extra(&mut c);
        tera().render("self_service.html", &c).unwrap()
    }

    #[test]
    fn a_domain_without_settings_offers_the_form() {
        let html = render(|_| {});
        assert!(html.contains(r#"action="/servers/4/self-service/save""#));
        assert!(html.contains(r#"value="OU=Sales,OU=Staff,DC=lab,DC=test""#));
        assert!(html.contains(r#"data-needs="admin""#));
        assert!(html.contains("Off"));
        assert!(!html.contains("Give it these rights"));
    }

    #[test]
    fn saved_settings_show_the_account_and_missing_rights_but_never_the_password() {
        // Made at run time: a password in the source looks like a real one to a scanner.
        let hidden = format!("limited-{}", 4711);
        let saved = Settings {
            server_id: 4,
            enabled: false,
            bind_dn: "CN=easydc-selfservice,CN=Users,DC=lab,DC=test".into(),
            bind_password: hidden.clone(),
            ous: vec!["OU=Sales,OU=Staff,DC=lab,DC=test".into()],
            ..Default::default()
        };
        let html = render(|c| {
            c.insert("form", &FormView { ous: saved.ous.clone(), ..Default::default() });
            c.insert("saved", &saved);
            c.insert("changed_at", "2026-12-22 10:00 UTC");
            c.insert("account_name", "easydc-selfservice");
            c.insert("missing", &settings::Missing { ous: saved.ous.clone(), policies: true });
            c.insert("missing_any", &true);
        });
        assert!(html.contains("easydc-selfservice"));
        assert!(!html.contains(&hidden));
        assert!(html.contains("Give it these rights"));
        assert!(html.contains("OU=Sales,OU=Staff,DC=lab,DC=test") && html.contains("cannot yet read the password policies"));
        assert!(html.contains(r#"action="/servers/4/self-service/grant""#));
        assert_eq!(html.matches(" checked").count(), 1, "the saved OU is ticked");
        let only_policies = render(|c| {
            c.insert("form", &FormView::default());
            c.insert("saved", &saved);
            c.insert("changed_at", "2026-12-22 10:00 UTC");
            c.insert("account_name", "easydc-selfservice");
            c.insert("missing", &settings::Missing { ous: vec![], policies: true });
            c.insert("missing_any", &true);
        });
        assert!(only_policies.contains("Give it these rights") && !only_policies.contains("for the users in"));
    }

    #[test]
    fn the_ssh_keys_box_is_never_greyed_out_while_it_is_ticked() {
        let ticked = render(|c| {
            c.insert("keys_ready", &false);
            c.insert("form", &FormView { ssh_keys: true, ..Default::default() });
        });
        assert!(!ticked.contains(" disabled aria-describedby=\"ssKeysHelp\""), "a greyed-out box is not sent, and saving would turn keys off");
        let foreign = render(|c| {
            c.insert("keys_ready", &false);
            c.insert("keys_foreign", &true);
        });
        assert!(foreign.contains(" disabled aria-describedby=\"ssKeysHelp\"") && foreign.contains("another schema file"));
        let moved = render(|c| {
            c.insert("saved", &Settings { enabled: true, ..Default::default() });
            c.insert("changed_at", "2026-12-22 10:00 UTC");
            c.insert("not_serving", "the server's address changed after self-service was turned on");
        });
        assert!(moved.contains("is not serving anyone") && moved.contains("address changed"));
    }

    #[test]
    fn the_ous_and_switches_are_read_from_the_form() {
        let pairs = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        let c = choice(&pairs(&[("account", "ss"), ("password", "pw"), ("ou", "OU=A,DC=x"), ("ou", "OU=B,DC=x"), ("ou", " "), ("enabled", "1")]));
        assert_eq!(c.ous, ["OU=A,DC=x", "OU=B,DC=x"]);
        assert!(c.enabled && !c.ssh_keys);
        assert_eq!((c.account.as_str(), c.password.as_str()), ("ss", "pw"));
        let need = |r| crate::access::need(&axum::http::Method::POST, r);
        assert_eq!(need("/servers/:id/self-service/save"), crate::access::Need::Admin);
        assert_eq!(need("/servers/:id/self-service/grant"), crate::access::Need::Admin);
    }
}
