//! The Sudo rules page: the rules SSSD reads from the directory, and adding,
//! changing, turning off or deleting one. Only an admin may change them,
//! because a sudo rule is root on the servers it names.

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use ldap3::{Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use tera::Context;

use super::{ldap_mgmt::get_server, path_segment};
use crate::{
    access,
    auth::CurrentUser,
    db,
    fsmo::Partitions,
    health::{attr_ci, attrs_ci, now_unix},
    ldap::{self, OP_TIMEOUT},
    models::Server,
    sudo::{self, Checked, Input, Rule, State as RuleState},
    AppState,
};

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Done {
    done: String,
    rule: String,
}

/// The form as it was sent, to show it again with what is wrong or what to
/// make sure of.
#[derive(Serialize, Default, Clone)]
struct FormView {
    dn: String,
    name: String,
    description: String,
    users: String,
    hosts: String,
    commands: String,
    run_as_users: String,
    run_as_groups: String,
    options: String,
    no_password: bool,
    order: String,
    not_before: String,
    not_after: String,
    error: Option<String>,
    warnings: Vec<String>,
    /// The warnings, as the admin saw them, so that saving anyway is about these.
    seen: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SaveForm {
    dn: String,
    name: String,
    description: String,
    users: String,
    hosts: String,
    commands: String,
    run_as_users: String,
    run_as_groups: String,
    options: String,
    no_password: Option<String>,
    order: String,
    not_before: String,
    not_after: String,
    seen: String,
}

impl SaveForm {
    fn input(&self) -> Input {
        Input {
            name: self.name.clone(),
            description: self.description.clone(),
            users: self.users.clone(),
            hosts: self.hosts.clone(),
            commands: self.commands.clone(),
            run_as_users: self.run_as_users.clone(),
            run_as_groups: self.run_as_groups.clone(),
            options: self.options.clone(),
            no_password: self.no_password.is_some(),
            order: self.order.clone(),
            not_before: self.not_before.clone(),
            not_after: self.not_after.clone(),
        }
    }

    fn view(&self) -> FormView {
        FormView {
            dn: self.dn.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            users: self.users.clone(),
            hosts: self.hosts.clone(),
            commands: self.commands.clone(),
            run_as_users: self.run_as_users.clone(),
            run_as_groups: self.run_as_groups.clone(),
            options: self.options.clone(),
            no_password: self.no_password.is_some(),
            order: self.order.clone(),
            not_before: self.not_before.clone(),
            not_after: self.not_after.clone(),
            ..Default::default()
        }
    }
}

/// The checked rule put back in the form, as it would be written: a computer
/// by both its names, names in lower case.
fn checked_view(dn: &str, c: &Checked, f: &SaveForm) -> FormView {
    let join = |v: &[String]| v.join("\n");
    FormView {
        dn: dn.to_string(),
        name: c.name.clone(),
        description: c.description.clone(),
        users: join(&c.users),
        hosts: join(&c.hosts),
        commands: join(&c.commands),
        run_as_users: join(&c.run_as_users),
        run_as_groups: join(&c.run_as_groups),
        options: join(&c.options.iter().filter(|o| *o != "!authenticate").cloned().collect::<Vec<_>>()),
        no_password: c.options.iter().any(|o| o == "!authenticate"),
        order: f.order.trim().to_string(),
        not_before: f.not_before.trim().to_string(),
        not_after: f.not_after.trim().to_string(),
        ..Default::default()
    }
}

/// Whether the warnings sent back with the form are the ones the admin was
/// shown. A browser sends every line break in a form back as CRLF, the
/// hidden field's too, so with two warnings or more the text never matched
/// and Save anyway asked again and again.
fn saw_these(seen: &str, warnings: &[String]) -> bool {
    seen.replace("\r\n", "\n") == warnings.join("\n")
}

/// Said only if it is true when the page loads.
fn done_message(rules: &[Rule], d: &Done) -> Option<String> {
    let found = rules.iter().find(|r| r.name.eq_ignore_ascii_case(&d.rule));
    // Not sss_cache -R: it only has SSSD read again the rules it already has
    // for a user, so a new one, or a user just added to one, would not show.
    let soon = "Servers see it within about 15 minutes. To have a server see it now, run systemctl restart sssd on it: it reads every rule again after about 10 seconds.";
    match (d.done.as_str(), found) {
        ("added", Some(r)) => Some(format!("The rule {} was added. {soon}", r.name)),
        ("saved", Some(r)) => Some(format!("The rule {} was saved. {soon}", r.name)),
        ("turned_off", Some(r)) if r.state == RuleState::TurnedOff => Some(format!(
            "The rule {} was turned off: it no longer names anyone. Servers see that within about 15 minutes, or at once after sss_cache -R. Delete it after {} hours, once every server has seen it.",
            r.name,
            sudo::FULL_REFRESH_HOURS
        )),
        ("deleted", None) if !d.rule.is_empty() => Some(format!(
            "The rule {} was deleted. Servers that have it may keep using it for up to {} hours, until SSSD's full refresh; run sss_cache -R on a server to drop it at once.",
            d.rule,
            sudo::FULL_REFRESH_HOURS
        )),
        ("readable", _) => Some(format!("Computers may now read the rules in OU={}.", sudo::OU)),
        _ => None,
    }
}

/// The names the form offers: users, `%groups`, and computers.
async fn names(conn: &mut ldap3::Ldap, base_dn: &str) -> (Vec<String>, Vec<String>) {
    let found = conn
        .with_timeout(OP_TIMEOUT)
        .search(
            base_dn,
            Scope::Subtree,
            "(|(&(objectClass=user)(!(objectClass=computer)))(objectClass=group)(objectClass=computer))",
            vec!["sAMAccountName", "objectClass"],
        )
        .await
        .ok()
        .and_then(|r| r.success().ok())
        .map(|(e, _)| e)
        .unwrap_or_default();
    let (mut who, mut hosts) = (Vec::new(), Vec::new());
    for e in found.into_iter().map(SearchEntry::construct) {
        let name = attr_ci(&e, "sAMAccountName").to_lowercase();
        let classes = attrs_ci(&e, "objectClass");
        let is = |c: &str| classes.iter().any(|x| x.eq_ignore_ascii_case(c));
        if name.is_empty() {
            continue;
        }
        if is("computer") {
            hosts.push(name.trim_end_matches('$').to_string());
        } else if is("group") {
            who.push(format!("%{name}"));
        } else {
            who.push(name);
        }
    }
    who.sort();
    hosts.sort();
    (who, hosts)
}

pub async fn page(State(state): State<AppState>, Path(id): Path<i64>, Query(d): Query<Done>) -> Response {
    match get_server(&state, id).await {
        None => Redirect::to("/").into_response(),
        Some(server) => render(&state, &server, None, None, &d).await,
    }
}

async fn render(state: &AppState, server: &Server, form: Option<FormView>, flash_error: Option<String>, d: &Done) -> Response {
    let mut ctx = Context::new();
    ctx.insert("server", server);
    ctx.insert("full_refresh_hours", &sudo::FULL_REFRESH_HOURS);
    ctx.insert("ou", &sudo::OU);
    let now = now_unix();
    let loaded: Result<(), String> = async {
        let (mut conn, base_dn) = ldap::open_after(server, flash_error.as_deref()).await?;
        let schema_dn = Partitions::read(&mut conn, &base_dn).await.schema;
        let schema = sudo::schema(&mut conn, &schema_dn).await?;
        ctx.insert("schema", &schema);
        ctx.insert("ready", &schema.ready());
        ctx.insert("ou_dn", &sudo::ou_dn(&base_dn));
        if !schema.ready() {
            return Ok(());
        }
        let rules = sudo::list(&mut conn, &base_dn, now).await?;
        let place = sudo::place(&mut conn, &base_dn).await?;
        let (who, hosts) = names(&mut conn, &base_dn).await;
        if let Some(done) = done_message(&rules, d) {
            ctx.insert("done", &done);
        }
        let unreadable = rules.iter().filter(|r| r.readable == Some(false)).count();
        let safe_to_delete: Vec<String> = rules
            .iter()
            .filter(|r| r.state == RuleState::TurnedOff && now - r.changed_unix >= sudo::FULL_REFRESH_HOURS * 3600)
            .map(|r| r.dn.clone())
            .collect();
        ctx.insert("rules", &rules);
        ctx.insert("place", &place);
        ctx.insert("unreadable", &unreadable);
        ctx.insert("safe_to_delete", &safe_to_delete);
        ctx.insert("who", &who);
        ctx.insert("hosts", &hosts);
        Ok(())
    }
    .await;
    let mut error = flash_error;
    if let Err(e) = loaded {
        error = error.or(Some(e));
    }
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    if let Some(f) = form {
        ctx.insert("form", &f);
    }
    Html(access::render(&state.tera, "sudo.html", &ctx)).into_response()
}

fn back(id: i64, done: &str, rule: &str) -> Response {
    Redirect::to(&format!("/servers/{id}/sudo?done={done}&rule={}", path_segment(rule))).into_response()
}

/// What saving came to: written, or the form again with what to fix or to
/// make sure of.
enum Saved {
    Done(&'static str, String),
    Again(Box<FormView>),
}

pub async fn save(State(state): State<AppState>, CurrentUser(actor): CurrentUser, Path(id): Path<i64>, Form(f): Form<SaveForm>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let editing = !f.dn.trim().is_empty();
    let mut logged: Option<(&'static str, String)> = None;
    let result: Result<Saved, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let schema_dn = Partitions::read(&mut conn, &base_dn).await.schema;
        if !sudo::schema(&mut conn, &schema_dn).await?.ready() {
            return Err("The domain's schema has no sudo rules yet. Follow the steps on this page first.".to_string());
        }
        let before = if editing { Some(sudo::find(&mut conn, &base_dn, f.dn.trim(), now_unix()).await?) } else { None };
        if before.as_ref().is_some_and(|b| b.state == RuleState::Defaults) {
            return Err(NOT_A_RULE.to_string());
        }
        let mut input = f.input();
        if before.is_some() {
            // The name is the rule's CN and stays, whatever it is: a rule made
            // elsewhere may have one EasyDC would not give a new rule.
            input.name = "kept".to_string();
        }
        let mut checked = match sudo::check_edit(&input, before.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                let mut v = f.view();
                v.error = Some(e);
                return Ok(Saved::Again(Box::new(v)));
            }
        };
        if let Some(b) = &before {
            checked.name = b.name.clone();
        }
        let (hosts, unknown) = sudo::resolve_hosts(&mut conn, &base_dn, &checked.hosts).await?;
        checked.hosts = hosts;
        let named = sudo::look_up(&mut conn, &base_dn, &sudo::names_of(&checked.users)).await?;
        let mut warnings = sudo::warnings(&checked, &named, &unknown);
        // A rule no server can read does nothing: one already marked so, or a
        // new one in an OU=SUDOers made without the read access.
        let unreadable = match &before {
            Some(b) => b.readable == Some(false),
            None => {
                let place = sudo::place(&mut conn, &base_dn).await?;
                place.exists && !place.readable
            }
        };
        if unreadable {
            warnings.push("The domain's computers may not read this rule, so no server will use it. Fix the read access first.".to_string());
        }
        if !warnings.is_empty() && !saw_these(&f.seen, &warnings) {
            let mut v = checked_view(f.dn.trim(), &checked, &f);
            v.seen = warnings.join("\n");
            v.warnings = warnings;
            return Ok(Saved::Again(Box::new(v)));
        }
        match before {
            Some(b) => {
                logged = Some(("sudo.rule_edit", format!("{}: {}", b.name, sudo::changes(&b, &checked))));
                sudo::update(&mut conn, &b.dn, &checked).await?;
                Ok(Saved::Done("saved", b.name))
            }
            None => {
                logged = Some(("sudo.rule_add", sudo::summary(&checked)));
                sudo::add(&mut conn, &base_dn, &checked).await?;
                Ok(Saved::Done("added", checked.name))
            }
        }
    }
    .await;
    if let Some((action, target)) = &logged {
        let outcome = result.as_ref().map(|_| ()).map_err(Clone::clone);
        db::log_action(&state.db, &actor, action, target, Some(id), &outcome).await;
    }
    match result {
        Ok(Saved::Done(done, name)) => back(id, done, &name),
        Ok(Saved::Again(v)) => render(&state, &server, Some(*v), None, &Done::default()).await,
        Err(e) => {
            let mut v = f.view();
            v.error = Some(e);
            render(&state, &server, Some(v), None, &Done::default()).await
        }
    }
}

/// sudo's own `cn=defaults`, which looks like a rule turned off.
const NOT_A_RULE: &str = "That is not a rule: \"defaults\" holds sudo's options for every rule on every server. \
     EasyDC does not change or delete it. Use the tool that made it.";

#[derive(Deserialize)]
pub struct RuleForm {
    dn: String,
}

pub async fn turn_off(State(state): State<AppState>, CurrentUser(actor): CurrentUser, Path(id): Path<i64>, Form(f): Form<RuleForm>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let mut target = f.dn.clone();
    let result: Result<String, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let rule = sudo::find(&mut conn, &base_dn, f.dn.trim(), now_unix()).await?;
        if rule.state == RuleState::Defaults {
            return Err(NOT_A_RULE.to_string());
        }
        target = format!("{} (users were: {})", rule.name, if rule.users.is_empty() { "none".to_string() } else { rule.users.join(", ") });
        sudo::turn_off(&mut conn, &rule.dn).await?;
        Ok(rule.name)
    }
    .await;
    let outcome = result.as_ref().map(|_| ()).map_err(Clone::clone);
    db::log_action(&state.db, &actor, "sudo.rule_turn_off", &target, Some(id), &outcome).await;
    match result {
        Ok(name) => back(id, "turned_off", &name),
        Err(e) => render(&state, &server, None, Some(e), &Done::default()).await,
    }
}

pub async fn delete(State(state): State<AppState>, CurrentUser(actor): CurrentUser, Path(id): Path<i64>, Form(f): Form<RuleForm>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let mut target = f.dn.clone();
    let result: Result<String, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let rule = sudo::find(&mut conn, &base_dn, f.dn.trim(), now_unix()).await?;
        target = format!(
            "{} (users: {}; hosts: {}; commands: {})",
            rule.name,
            if rule.users.is_empty() { "none".to_string() } else { rule.users.join(", ") },
            rule.hosts.join(", "),
            rule.commands.join(", ")
        );
        if rule.is_defaults() {
            return Err(NOT_A_RULE.to_string());
        }
        sudo::delete(&mut conn, &rule.dn).await?;
        Ok(rule.name)
    }
    .await;
    let outcome = result.as_ref().map(|_| ()).map_err(Clone::clone);
    db::log_action(&state.db, &actor, "sudo.rule_delete", &target, Some(id), &outcome).await;
    match result {
        Ok(name) => back(id, "deleted", &name),
        Err(e) => render(&state, &server, None, Some(e), &Done::default()).await,
    }
}

/// Let computers read the rules in OU=SUDOers, when it was made without that.
pub async fn grant_read(State(state): State<AppState>, CurrentUser(actor): CurrentUser, Path(id): Path<i64>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return Redirect::to("/").into_response();
    };
    let mut target = format!("OU={}", sudo::OU);
    let result: Result<(), String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        target = sudo::ou_dn(&base_dn);
        sudo::grant_read(&mut conn, &base_dn).await.map(|_| ())
    }
    .await;
    db::log_action(&state.db, &actor, "sudo.grant_read", &target, Some(id), &result).await;
    match result {
        Ok(()) => back(id, "readable", ""),
        Err(e) => render(&state, &server, None, Some(e), &Done::default()).await,
    }
}

/// One of the two schema files, with this forest's schema DN in it, for the DC
/// that holds the schema master.
pub async fn schema_ldif(State(state): State<AppState>, Path((id, file)): Path<(i64, String)>) -> Response {
    let Some(part) = sudo::Part::from_file(&file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(server) = get_server(&state, id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let schema: Result<String, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        Ok(Partitions::read(&mut conn, &base_dn).await.schema)
    }
    .await;
    match schema {
        Ok(schema) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", part.file_name())),
            ],
            sudo::schema_ldif(part, &schema),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, format!("The schema file could not be made: {e}")).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, state: RuleState) -> Rule {
        Rule {
            dn: format!("CN={name},OU=SUDOers,DC=lab,DC=test"),
            name: name.into(),
            description: String::new(),
            users: vec![],
            hosts: vec![],
            commands: vec![],
            run_as_users: vec![],
            run_as_groups: vec![],
            options: vec![],
            no_password: false,
            order: None,
            not_before: None,
            not_after: None,
            not_before_input: String::new(),
            not_after_input: String::new(),
            state,
            elsewhere: None,
            readable: Some(true),
            changed_unix: 0,
        }
    }

    fn done(done: &str, rule: &str) -> Done {
        Done { done: done.into(), rule: rule.into() }
    }

    fn page(extra: impl FnOnce(&mut Context)) -> String {
        let mut t = tera::Tera::new("templates/**/*.html").expect("templates parse");
        t.register_function("app_version", |_: &std::collections::HashMap<String, tera::Value>| Ok(tera::Value::String("test".into())));
        let mut c = Context::new();
        c.insert("server", &serde_json::json!({ "id": 7, "name": "LAB" }));
        c.insert("full_refresh_hours", &sudo::FULL_REFRESH_HOURS);
        c.insert("ou", &sudo::OU);
        c.insert("ou_dn", "OU=SUDOers,DC=lab,DC=test");
        extra(&mut c);
        t.render("sudo.html", &c).unwrap()
    }

    #[test]
    fn save_anyway_takes_the_warnings_back_as_a_browser_sends_them() {
        let two = vec!["No password is asked.".to_string(), "Every command on every server.".to_string()];
        assert!(saw_these("No password is asked.\r\nEvery command on every server.", &two), "CRLF, as a browser sends it");
        assert!(saw_these("No password is asked.\nEvery command on every server.", &two), "LF, as the page has it");
        assert!(saw_these("No password is asked.", &two[..1]), "one warning has no line break");
        assert!(!saw_these("No password is asked.", &two), "a warning added since is asked about");
        assert!(!saw_these("", &two), "the first save");
    }

    #[test]
    fn without_the_schema_the_page_is_the_guide() {
        let html = page(|c| {
            c.insert("schema", &sudo::Schema { attributes: 10, class: false });
            c.insert("ready", &false);
        });
        assert!(html.contains("/servers/7/sudo/schema/attributes.ldif") && html.contains("/servers/7/sudo/schema/class.ldif"));
        assert!(html.contains("1. The attributes (already in)"), "a change that stopped half way");
        assert!(html.contains("cannot be undone"));
        assert!(!html.contains("Add rule</button>"));
    }

    #[test]
    fn the_page_lists_rules_and_says_what_is_wrong_with_them() {
        let mut off = rule("old", RuleState::TurnedOff);
        off.changed_unix = 1;
        let mut web = rule("web", RuleState::Active);
        web.users = vec!["%ops".into()];
        web.hosts = vec!["web1".into(), "web1.lab.test".into()];
        web.commands = vec!["ALL".into(), "!/usr/bin/su".into()];
        web.no_password = true;
        web.readable = Some(false);
        web.elsewhere = Some("OU=Linux,DC=lab,DC=test".into());
        let mut defaults = rule("defaults", RuleState::Defaults);
        defaults.options = vec!["use_pty".into()];
        let html = page(|c| {
            c.insert("schema", &sudo::Schema { attributes: 10, class: true });
            c.insert("ready", &true);
            c.insert("place", &sudo::Place { exists: true, readable: false });
            c.insert("rules", &[web, off.clone(), defaults]);
            c.insert("unreadable", &1);
            c.insert("safe_to_delete", &[off.dn.clone()]);
            c.insert("who", &["ann", "%ops"]);
            c.insert("hosts", &["web1"]);
        });
        assert!(html.contains(r#"action="/servers/7/sudo/grant-read""#), "the OU's read access can be fixed");
        for shown in ["No password", "Not readable", "Turned off", "web1, web1.lab.test", "Left out: easy to get around", "OU=Linux,DC=lab,DC=test"] {
            assert!(html.contains(shown), "{shown}");
        }
        assert!(html.contains("Deleting it now is safe."), "turned off long ago");
        assert!(html.contains("keep using it for up to 6 hours"), "a rule that still names people");
        assert_eq!(html.matches(r##"data-bs-target="#turnOffModal""##).count(), 1, "only a rule that names people can be turned off");
        assert!(html.contains(r#"<option value="%ops">"#));
        assert!(html.contains("Options for every server") && html.contains("use_pty"));
        assert!(!html.contains("Delete defaults") && !html.contains("Edit defaults"), "sudo's defaults are not a rule to change here");
    }

    #[test]
    fn a_rule_to_make_sure_of_comes_back_with_its_warnings() {
        let form = FormView {
            name: "all".into(),
            users: "ALL".into(),
            hosts: "ALL".into(),
            commands: "ALL".into(),
            warnings: vec!["Every command on every server".into()],
            seen: "Every command on every server".into(),
            ..Default::default()
        };
        let html = page(|c| {
            c.insert("schema", &sudo::Schema { attributes: 10, class: true });
            c.insert("ready", &true);
            c.insert("place", &sudo::Place { exists: false, readable: false });
            c.insert("rules", &Vec::<Rule>::new());
            c.insert("safe_to_delete", &Vec::<String>::new());
            c.insert("form", &form);
        });
        assert!(html.contains("Make sure this is what you mean") && html.contains("Save anyway"));
        assert!(html.contains(r#"name="seen" value="Every command on every server""#));
        assert!(html.contains("bootstrap.Modal.getOrCreateInstance(modal).show()"), "the dialog opens again");
        assert!(html.contains("It makes that OU when you add the first rule"));
    }

    #[test]
    fn done_is_said_only_when_the_page_shows_it() {
        let rules = [rule("web", RuleState::Active), rule("old", RuleState::TurnedOff)];
        let added = done_message(&rules, &done("added", "web")).unwrap();
        assert!(added.contains("systemctl restart sssd") && !added.contains("sss_cache -R"), "sss_cache -R does not fetch a new rule: {added}");
        assert!(done_message(&rules, &done("turned_off", "old")).unwrap().contains("sss_cache -R"));
        assert!(done_message(&rules, &done("added", "gone")).is_none());
        assert!(done_message(&rules, &done("turned_off", "old")).unwrap().contains("Delete it after 6 hours"));
        assert!(done_message(&rules, &done("turned_off", "web")).is_none(), "it still names someone");
        assert!(done_message(&rules, &done("deleted", "gone")).unwrap().contains("up to 6 hours"));
        assert!(done_message(&rules, &done("deleted", "web")).is_none(), "it is still there");
        assert!(done_message(&rules, &done("whatever", "web")).is_none());
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ReachQuery {
    user: Option<String>,
    group: Option<String>,
    computer: Option<String>,
}

/// For a user's, group's or computer's panel: the rules that reach it, and
/// why. Anyone may read them, as they may read the rules on the page.
pub async fn reach(State(state): State<AppState>, Path(id): Path<i64>, Query(q): Query<ReachQuery>) -> Response {
    let answer = |v: serde_json::Value| axum::Json(v).into_response();
    let Some(server) = get_server(&state, id).await else {
        return answer(serde_json::json!({ "error": "This server is no longer in EasyDC" }));
    };
    let found: Result<serde_json::Value, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let schema_dn = Partitions::read(&mut conn, &base_dn).await.schema;
        if !sudo::schema(&mut conn, &schema_dn).await?.ready() {
            return Ok(serde_json::json!({ "ready": false }));
        }
        let now = now_unix();
        let reaching = match (q.user, q.group, q.computer) {
            (Some(u), None, None) => sudo::reaching_user(&mut conn, &base_dn, &u, now).await?,
            (None, Some(g), None) => sudo::reaching_group(&mut conn, &base_dn, &g, now).await?,
            (None, None, Some(c)) => sudo::reaching_computer(&mut conn, &base_dn, &c, now).await?,
            _ => return Err("Ask for one user, group or computer.".to_string()),
        };
        Ok(serde_json::json!({ "ready": true, "page": format!("/servers/{id}/sudo"), "reaching": reaching }))
    }
    .await;
    match found {
        Ok(v) => answer(v),
        Err(e) => answer(serde_json::json!({ "error": e })),
    }
}
