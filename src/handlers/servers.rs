use axum::{
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Redirect},
    Form,
};
use serde::Deserialize;
use tera::Context;

use crate::{auth::CurrentUser, db, models::Server, AppState};

// ── audit log view ─────────────────────────────────────────────────────────────

/// The Audit Log page: a search, "failures only", and a page number.
#[derive(Deserialize, Default)]
pub struct AuditView {
    #[serde(default)]
    pub q: String,
    /// "1" for failures only.
    #[serde(default)]
    pub failures: String,
    /// Text, so that a mistyped page number is page 1 rather than an error.
    #[serde(default)]
    pub page: String,
}

const AUDIT_PAGE_SIZE: i64 = 100;

pub async fn audit(State(state): State<AppState>, Query(view): Query<AuditView>) -> impl IntoResponse {
    let failures = view.failures == "1";
    let wanted = view.page.trim().parse::<i64>().unwrap_or(1).max(1);
    let (mut entries, mut total) = (Vec::new(), 0);
    let mut error = None;
    match db::search_audit(&state.db, &view.q, failures, AUDIT_PAGE_SIZE, (wanted - 1) * AUDIT_PAGE_SIZE).await {
        Ok(found) => (entries, total) = found,
        Err(e) => error = Some(format!("The audit log could not be read: {e}")),
    }
    let mut ctx = audit_context(&view, failures, wanted, entries, total, error);
    if let Ok(r) = crate::audit::load(&state.db).await
        && r.keep_days > 0
    {
        ctx.insert("retention", &r.describe());
    }
    Html(crate::access::render(&state.tera, "audit.html", &ctx))
}

fn audit_context(
    view: &AuditView,
    failures: bool,
    page: i64,
    entries: Vec<crate::models::AuditEntry>,
    total: i64,
    error: Option<String>,
) -> Context {
    let pages = ((total + AUDIT_PAGE_SIZE - 1) / AUDIT_PAGE_SIZE).max(1);
    let first = (page - 1) * AUDIT_PAGE_SIZE + 1;
    // Links keep the search and the filter.
    let mut keep = Vec::new();
    if !view.q.trim().is_empty() {
        keep.push(("q", view.q.trim()));
    }
    if failures {
        keep.push(("failures", "1"));
    }
    let qs = keep.iter().map(|(k, v)| format!("{k}={}", super::path_segment(v))).collect::<Vec<_>>().join("&");
    let mut ctx = Context::new();
    ctx.insert("q", view.q.trim());
    ctx.insert("failures", &failures);
    ctx.insert("filtered", &!keep.is_empty());
    ctx.insert("entries", &entries);
    ctx.insert("total", &total);
    ctx.insert("first", &first);
    ctx.insert("last", &(first + entries.len() as i64 - 1));
    ctx.insert("page", &page);
    ctx.insert("pages", &pages);
    ctx.insert("page_links", &page_links(page, pages));
    ctx.insert("link", &if qs.is_empty() { "/audit?".to_string() } else { format!("/audit?{qs}&") });
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    ctx
}

/// The page numbers to offer: the first and last, and two either side of
/// this one; 0 marks a gap.
fn page_links(page: i64, pages: i64) -> Vec<i64> {
    let mut want: Vec<i64> = [1, pages, page - 2, page - 1, page, page + 1, page + 2]
        .into_iter()
        .filter(|n| (1..=pages).contains(n))
        .collect();
    want.sort_unstable();
    want.dedup();
    let mut out = Vec::new();
    for n in want {
        if out.last().is_some_and(|last| n - last > 1) {
            out.push(0);
        }
        out.push(n);
    }
    out
}

/// `?check=ID`: after a server is added or changed, the Servers page signs in
/// to it once and says whether that worked, so a mistyped address or
/// password shows up straight away rather than on the next page opened.
#[derive(Deserialize, Default)]
pub struct DashboardView {
    #[serde(default)]
    pub check: String,
    /// A server whose edit was refused because it needed the bind password.
    #[serde(default)]
    pub password: String,
}

pub async fn dashboard(State(state): State<AppState>, Query(view): Query<DashboardView>) -> impl IntoResponse {
    let servers = sqlx::query_as::<_, Server>("SELECT * FROM servers ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let checked = match view.check.parse::<i64>().ok().and_then(|id| servers.iter().find(|s| s.id == id)) {
        Some(server) => Some((server.name.clone(), crate::ldap::open_new(server).await.map(|(_, base_dn)| base_dn))),
        None => None,
    };
    let refused = view.password.parse::<i64>().ok().and_then(|id| servers.iter().find(|s| s.id == id));
    let mut ctx = dashboard_context(&servers, checked);
    if let Some(server) = refused {
        ctx.insert("refused", &server.name);
    }
    Html(crate::access::render(&state.tera, "dashboard.html", &ctx))
}

fn dashboard_context(servers: &[Server], checked: Option<(String, Result<String, String>)>) -> Context {
    let mut ctx = Context::new();
    ctx.insert("servers", servers);
    if let Some((name, result)) = checked {
        let (ok, message) = match result {
            Ok(base_dn) => (true, format!("EasyDC signed in to {name} and found the domain {base_dn}.")),
            Err(e) => (false, format!("Saved {name}, but EasyDC could not sign in to it. {e}")),
        };
        ctx.insert("check", &serde_json::json!({ "ok": ok, "message": message }));
    }
    ctx
}

/// Back to the Servers page after a save: check the server if it was saved.
fn saved(id: Option<i64>) -> Redirect {
    match id {
        Some(id) => Redirect::to(&format!("/?check={id}")),
        None => Redirect::to("/"),
    }
}

pub async fn server_detail(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let server = sqlx::query_as::<_, Server>("SELECT * FROM servers WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .unwrap();

    match server {
        None => Redirect::to("/").into_response(),
        Some(server) => {
            let mut ctx = Context::new();
            ctx.insert("server", &server);
            // Only an admin can turn it on for others, so only an admin is told.
            if crate::access::current().admin {
                ctx.insert("without_two_factor", &db::admins_without_two_factor(&state.db).await);
                if let Some(notice) = state.tls.as_ref().and_then(|live| crate::tls::notice(&live.info())) {
                    ctx.insert("certificate_notice", &notice);
                }
            }
            Html(crate::access::render(&state.tera, "server_detail.html", &ctx)).into_response()
        }
    }
}

/// The server's functional level, for its details on the page. Pages load
/// it afterwards, so a DC that is down cannot hold them up.
pub async fn server_level(State(state): State<AppState>, Path(id): Path<i64>) -> axum::response::Response {
    let server = sqlx::query_as::<_, Server>("SELECT * FROM servers WHERE id = ?").bind(id).fetch_optional(&state.db).await;
    let Ok(Some(server)) = server else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let key = (server.id, server.ldap_url.clone());
    let kept = LEVELS.lock().ok().and_then(|l| l.as_ref()?.get(&key).filter(|(at, _)| at.elapsed() < LEVEL_KEPT).map(|(_, v)| v.clone()));
    if let Some(levels) = kept {
        return axum::Json(levels).into_response();
    }
    match crate::ldap::root_levels(&server).await {
        Ok((domain, forest, dc)) => {
            let levels = serde_json::to_value(crate::level::badge(domain, forest, dc)).unwrap_or_default();
            if let Ok(mut l) = LEVELS.lock() {
                l.get_or_insert_with(Default::default).insert(key, (std::time::Instant::now(), levels.clone()));
            }
            axum::Json(levels).into_response()
        }
        Err(_) => axum::http::StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// The banner's text while another of the server's DCs is in use, for a page
/// that learned it from an answer it loaded afterwards. Empty otherwise.
pub async fn server_fallback(State(state): State<AppState>, Path(id): Path<i64>) -> axum::response::Response {
    let Some(server) = known_server(&state, id).await else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let f = crate::failover::status(id, &crate::ldap::url_place(&server.ldap_url).0);
    axum::Json(f.map(|f| f.view()).unwrap_or_else(|| serde_json::json!({}))).into_response()
}

/// The level is on every page of a server (in the sidebar), and on the
/// Servers page for each one, but it only changes when someone raises it
/// with samba-tool: read it at most this often. A failed read is not kept.
const LEVEL_KEPT: std::time::Duration = std::time::Duration::from_secs(600);

type KeptLevels = std::collections::HashMap<(i64, String), (std::time::Instant, serde_json::Value)>;
static LEVELS: std::sync::Mutex<Option<KeptLevels>> = std::sync::Mutex::new(None);

// ── the sidebar and the Overview ────────────────────────────────────────────

/// The servers for the sidebar's switcher: names only, never their settings.
pub async fn switcher(State(state): State<AppState>) -> axum::response::Response {
    let rows = sqlx::query_as::<_, (i64, String)>("SELECT id, name FROM servers ORDER BY name").fetch_all(&state.db).await;
    match rows {
        Ok(rows) => {
            let list: Vec<_> = rows.into_iter().map(|(id, name)| serde_json::json!({ "id": id, "name": name })).collect();
            axum::Json(list).into_response()
        }
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn known_server(state: &AppState, id: i64) -> Option<Server> {
    sqlx::query_as::<_, Server>("SELECT * FROM servers WHERE id = ?").bind(id).fetch_optional(&state.db).await.ok().flatten()
}

fn failed(error: String) -> axum::response::Response {
    (axum::http::StatusCode::BAD_GATEWAY, axum::Json(serde_json::json!({ "error": error }))).into_response()
}

#[derive(Deserialize, Default)]
pub struct FindQuery {
    #[serde(default)]
    pub q: String,
}

/// The search box. Two letters at least, so one keystroke does not walk the
/// whole directory.
pub async fn find(State(state): State<AppState>, Path(id): Path<i64>, Query(query): Query<FindQuery>) -> axum::response::Response {
    let Some(server) = known_server(&state, id).await else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let text: String = query.q.trim().chars().take(64).collect();
    if text.chars().count() < 2 {
        return axum::Json(Vec::<crate::ldap::Found>::new()).into_response();
    }
    let result = async {
        let (mut conn, base_dn) = crate::ldap::open(&server).await?;
        crate::ldap::find(&mut conn, &base_dn, &text).await
    }
    .await;
    match result {
        Ok(found) => axum::Json(found).into_response(),
        Err(e) => failed(e),
    }
}

/// The Overview's counts. Loaded after the page, so a DC that is down cannot
/// hold it up.
pub async fn overview_directory(State(state): State<AppState>, Path(id): Path<i64>) -> axum::response::Response {
    let Some(server) = known_server(&state, id).await else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let result: Result<_, String> = async {
        let (mut conn, base_dn) = crate::ldap::open(&server).await?;
        let users = crate::ldap::list_users(&mut conn, &base_dn).await?;
        let groups = crate::ldap::group_names(&mut conn, &base_dn).await?;
        let computers = crate::ldap::list_computers(&mut conn, &base_dn).await?;
        Ok((users, groups.len(), computers.len()))
    }
    .await;
    match result {
        Ok((users, groups, computers)) => {
            let count = |test: fn(&crate::ldap::LdapUser) -> bool| users.iter().filter(|u| test(u)).count();
            axum::Json(serde_json::json!({
                "users": users.len(),
                "disabled": count(|u| !u.enabled),
                "locked": count(|u| u.locked),
                "expired": count(|u| u.expired),
                "password": count(|u| !u.password.is_empty()),
                "groups": groups,
                "computers": computers,
            }))
            .into_response()
        }
        Err(e) => failed(e),
    }
}

/// How long the Overview reuses a health check. The full check talks to every
/// DC, too much to repeat each time someone opens the page.
const HEALTH_KEPT: std::time::Duration = std::time::Duration::from_secs(300);

type KeptHealth = std::collections::HashMap<(i64, String), (std::time::Instant, serde_json::Value)>;
static HEALTH: std::sync::Mutex<Option<KeptHealth>> = std::sync::Mutex::new(None);

#[derive(Deserialize, Default)]
pub struct OverviewQuery {
    #[serde(default)]
    pub fresh: String,
}

/// The Overview's health and replication, read-only.
pub async fn overview_health(State(state): State<AppState>, Path(id): Path<i64>, Query(query): Query<OverviewQuery>) -> axum::response::Response {
    let Some(server) = known_server(&state, id).await else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let key = (id, server.ldap_url.clone());
    let hidden = db::hidden_findings(&state.db, id).await;
    if query.fresh != "1" {
        let kept = HEALTH.lock().ok().and_then(|h| h.as_ref()?.get(&key).filter(|(at, _)| at.elapsed() < HEALTH_KEPT).map(|(_, v)| v.clone()));
        if let Some(value) = kept {
            return axum::Json(without_hidden(value, &hidden)).into_response();
        }
    }
    let (health, replication) = tokio::join!(crate::health::run(&server), crate::replication::report(&server));
    let health = match health {
        Ok(h) => h,
        Err(e) => return failed(e),
    };
    let value = overview_summary(id, &health, replication);
    if let Ok(mut kept) = HEALTH.lock() {
        kept.get_or_insert_with(Default::default).insert(key, (std::time::Instant::now(), value.clone()));
    }
    axum::Json(without_hidden(value, &hidden)).into_response()
}

/// The summary without the findings someone hid. The kept summary has them
/// all, so hiding or showing one needs no fresh check.
fn without_hidden(mut value: serde_json::Value, hidden: &[crate::health::HiddenRow]) -> serde_json::Value {
    if let Some(problems) = value.get_mut("problems").and_then(|p| p.as_array_mut()) {
        problems.retain(|p| {
            let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            crate::health::hidden_by(hidden, s("id"), s("status"), s("fingerprint")).is_none()
        });
    }
    value
}

fn overview_summary(id: i64, health: &crate::health::HealthReport, replication: Result<crate::replication::Report, String>) -> serde_json::Value {
    use crate::health::{FAIL, WARN};
    let problems: Vec<_> = health
        .checks
        .iter()
        .filter(|c| c.status == FAIL || c.status == WARN)
        .map(|c| {
            let page = c.link.as_ref().map_or("health", |l| l.path);
            serde_json::json!({ "id": c.id, "fingerprint": c.fingerprint, "status": c.status, "title": c.title, "summary": c.summary, "href": format!("/servers/{id}/{page}") })
        })
        .collect();
    let (replication, replication_error) = match replication {
        Ok(r) => (Some(replication_view(&r)), None),
        Err(e) => (None, Some(e)),
    };
    serde_json::json!({ "problems": problems, "replication": replication, "replication_error": replication_error })
}

/// Each DC as one line: the worst of its replication links.
fn replication_view(report: &crate::replication::Report) -> serde_json::Value {
    let dcs: Vec<_> = report
        .dcs
        .iter()
        .map(|d| {
            let bad = d.links.iter().filter(|l| l.status == "fail").count();
            let slow = d.links.iter().filter(|l| l.status == "warn").count();
            let (state, note) = if let Some(e) = &d.error {
                ("fail", e.clone())
            } else if d.links.is_empty() {
                ("warn", "Receives from no other DC".to_string())
            } else if bad > 0 {
                ("fail", format!("{bad} of {} links failing", d.links.len()))
            } else if slow > 0 {
                ("warn", format!("{slow} of {} links behind", d.links.len()))
            } else {
                ("ok", format!("{} links healthy", d.links.len()))
            };
            let note = if d.site.is_empty() { note } else { format!("{} · {note}", d.site) };
            serde_json::json!({ "name": d.name, "state": state, "note": note })
        })
        .collect();
    serde_json::json!({ "dcs": dcs })
}

#[derive(Deserialize)]
pub struct ServerForm {
    pub name: String,
    pub ldap_url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub skip_tls: Option<String>,
}

pub async fn create_server(
    State(state): State<AppState>,
    CurrentUser(actor): CurrentUser,
    Form(form): Form<ServerForm>,
) -> impl IntoResponse {
    let skip_tls = form.skip_tls.is_some();
    let res = sqlx::query(
        "INSERT INTO servers (name, ldap_url, bind_dn, bind_password, skip_tls) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&form.name)
    .bind(&form.ldap_url)
    .bind(&form.bind_dn)
    .bind(&form.bind_password)
    .bind(skip_tls)
    .execute(&state.db)
    .await;

    let id = res.as_ref().ok().map(|r| r.last_insert_rowid());
    let result = res.map(|_| ()).map_err(|e| e.to_string());
    db::log_action(&state.db, &actor, "server.create", &form.name, id, &result).await;

    saved(id)
}

#[derive(Deserialize)]
pub struct UpdateServerForm {
    pub name: String,
    pub ldap_url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub skip_tls: Option<String>,
}

/// Why an edit has to bring the bind password again, if it does. The saved
/// password goes only where it went before, and no less safely: otherwise an
/// EasyDC admin, or whoever has their session, could point a server at a host
/// of their own and have EasyDC send it the domain's password.
fn password_needed(old: &Server, ldap_url: &str, skip_tls: bool) -> Option<&'static str> {
    if !old.ldap_url.trim().eq_ignore_ascii_case(ldap_url.trim()) {
        Some("The LDAP URL changed, so the bind password has to be typed again.")
    } else if skip_tls && !old.skip_tls {
        Some("Skip TLS verification was turned on, so the bind password has to be typed again.")
    } else {
        None
    }
}

enum Edited {
    Saved,
    NeedsPassword,
    Failed,
}

async fn edit_server(pool: &sqlx::SqlitePool, actor: &str, id: i64, form: &UpdateServerForm) -> Edited {
    let skip_tls = form.skip_tls.is_some();
    let old = match sqlx::query_as::<_, Server>("SELECT * FROM servers WHERE id = ?").bind(id).fetch_optional(pool).await {
        Ok(Some(old)) => old,
        Ok(None) => return Edited::Failed,
        Err(e) => {
            db::log_action(pool, actor, "server.update", &form.name, Some(id), &Err(e.to_string())).await;
            return Edited::Failed;
        }
    };

    let res = if form.bind_password.is_empty() {
        if let Some(why) = password_needed(&old, &form.ldap_url, skip_tls) {
            db::log_action(pool, actor, "server.update", &form.name, Some(id), &Err(why.to_string())).await;
            return Edited::NeedsPassword;
        }
        sqlx::query(
            "UPDATE servers SET name=?, ldap_url=?, bind_dn=?, skip_tls=? WHERE id=?",
        )
        .bind(&form.name)
        .bind(&form.ldap_url)
        .bind(&form.bind_dn)
        .bind(skip_tls)
        .bind(id)
        .execute(pool)
        .await
    } else {
        sqlx::query(
            "UPDATE servers SET name=?, ldap_url=?, bind_dn=?, bind_password=?, skip_tls=? WHERE id=?",
        )
        .bind(&form.name)
        .bind(&form.ldap_url)
        .bind(&form.bind_dn)
        .bind(&form.bind_password)
        .bind(skip_tls)
        .bind(id)
        .execute(pool)
        .await
    };

    let ok = res.is_ok();
    let result = res.map(|_| ()).map_err(|e| e.to_string());
    db::log_action(pool, actor, "server.update", &form.name, Some(id), &result).await;
    if ok && !old.ldap_url.trim().eq_ignore_ascii_case(form.ldap_url.trim()) {
        crate::failover::forget(pool, id).await;
    }
    if ok { Edited::Saved } else { Edited::Failed }
}

pub async fn update_server(
    State(state): State<AppState>,
    CurrentUser(actor): CurrentUser,
    Path(id): Path<i64>,
    Form(form): Form<UpdateServerForm>,
) -> impl IntoResponse {
    match edit_server(&state.db, &actor, id, &form).await {
        Edited::Saved => saved(Some(id)),
        Edited::NeedsPassword => Redirect::to(&format!("/?password={id}")),
        Edited::Failed => saved(None),
    }
}

pub async fn delete_server(
    State(state): State<AppState>,
    CurrentUser(actor): CurrentUser,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let res = sqlx::query("DELETE FROM servers WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await;
    if res.is_ok() {
        let _ = db::show_finding(&state.db, id, None).await;
        crate::failover::forget(&state.db, id).await;
        crate::selfservice::settings::forget(&state.db, id).await;
        crate::selfservice::session::end_all(&state.db, id).await;
    }

    let result = res.map(|_| ()).map_err(|e| e.to_string());
    db::log_action(&state.db, &actor, "server.delete", &id.to_string(), Some(id), &result).await;

    Redirect::to("/")
}

#[cfg(test)]
mod dashboard_tests {
    use super::dashboard_context;
    use crate::models::Server;

    fn server(id: i64, url: &str, skip_tls: bool) -> Server {
        Server {
            id,
            name: format!("DC{id}"),
            ldap_url: url.into(),
            bind_dn: "CN=Administrator,CN=Users,DC=lab,DC=test".into(),
            bind_password: "secret".into(),
            skip_tls,
        }
    }

    fn render(checked: Option<(String, Result<String, String>)>) -> String {
        let servers = [server(1, "ldaps://dc1.lab.test", false), server(2, "ldaps://dc2.lab.test", true), server(3, "ldap://dc3", false)];
        super::audit_page_tests::tera().render("dashboard.html", &dashboard_context(&servers, checked)).unwrap()
    }

    #[test]
    fn a_saved_server_is_checked_and_the_result_shown() {
        let html = render(Some(("LAB".into(), Ok("DC=lab,DC=test".into()))));
        assert!(html.contains("alert-success"), "{html}");
        assert!(html.contains("EasyDC signed in to LAB and found the domain DC=lab,DC=test."));

        let html = render(Some(("LAB".into(), Err("Sign-in to the DC failed: wrong.".into()))));
        assert!(html.contains("alert-warning"));
        assert!(html.contains("Saved LAB, but EasyDC could not sign in to it. Sign-in to the DC failed: wrong."));

        let html = render(None);
        assert!(!html.contains("EasyDC signed in to") && !html.contains("could not sign in"));
        assert!(!html.contains("secret"), "the bind password never reaches the page");
        assert!(html.contains(r#"data-url="/servers/2/level""#), "each card loads its level");
    }

    #[test]
    fn a_refused_edit_says_why() {
        let servers = [server(1, "ldaps://dc1.lab.test", false)];
        let mut ctx = dashboard_context(&servers, None);
        ctx.insert("refused", "DC1");
        let html = super::audit_page_tests::tera().render("dashboard.html", &ctx).unwrap();
        assert!(html.contains("DC1 was not saved."), "{html}");
        assert!(html.contains(r#"data-url="ldaps:&#x2F;&#x2F;dc1.lab.test""#), "the dialog knows the saved address");
        assert!(!render(None).contains("was not saved"));
    }

    #[test]
    fn each_card_says_how_the_connection_is_protected() {
        let html = render(None);
        assert_eq!(html.matches(">Certificate checked<").count(), 1);
        assert_eq!(html.matches(">Certificate not checked<").count(), 1);
        assert_eq!(html.matches(">Not encrypted<").count(), 1);
    }
}

#[cfg(test)]
mod edit_tests {
    use super::{edit_server, password_needed, Edited, UpdateServerForm};
    use crate::models::Server;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::SqlitePool;
    use std::str::FromStr;

    async fn pool() -> SqlitePool {
        let path = std::env::temp_dir().join(format!("easydc-test-{}.db", uuid::Uuid::new_v4()));
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display())).unwrap().create_if_missing(true);
        let pool = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await.unwrap();
        crate::db::init_tables(&pool).await.unwrap();
        sqlx::query("INSERT INTO servers (name, ldap_url, bind_dn, bind_password, skip_tls) VALUES ('LAB', 'ldaps://dc1.lab.test', 'CN=Administrator,CN=Users,DC=lab,DC=test', 'saved-secret', 0)")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    fn form(url: &str, password: &str, skip_tls: bool) -> UpdateServerForm {
        UpdateServerForm {
            name: "LAB DC".into(),
            ldap_url: url.into(),
            bind_dn: "CN=Administrator,CN=Users,DC=lab,DC=test".into(),
            bind_password: password.into(),
            skip_tls: skip_tls.then(|| "on".into()),
        }
    }

    async fn stored(pool: &SqlitePool) -> Server {
        sqlx::query_as("SELECT * FROM servers WHERE id = 1").fetch_one(pool).await.unwrap()
    }

    async fn last_audit(pool: &SqlitePool) -> (String, Option<String>) {
        sqlx::query_as("SELECT result, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetch_one(pool).await.unwrap()
    }

    #[test]
    fn only_a_new_address_or_a_weaker_check_needs_the_password() {
        let old = Server {
            id: 1,
            name: "LAB".into(),
            ldap_url: "ldaps://dc1.lab.test".into(),
            bind_dn: "CN=Administrator,CN=Users,DC=lab,DC=test".into(),
            bind_password: "saved-secret".into(),
            skip_tls: false,
        };
        assert_eq!(password_needed(&old, "ldaps://dc1.lab.test", false), None);
        assert_eq!(password_needed(&old, " LDAPS://DC1.lab.test ", false), None, "the same address, written differently");
        assert!(password_needed(&old, "ldaps://evil.example", false).is_some());
        assert!(password_needed(&old, "ldap://dc1.lab.test", false).is_some(), "down to ldap://");
        assert!(password_needed(&old, "ldaps://dc1.lab.test:6360", false).is_some());
        assert!(password_needed(&old, "ldaps://dc1.lab.test", true).is_some(), "skip TLS turned on");
        let skipping = Server { skip_tls: true, ..old };
        assert_eq!(password_needed(&skipping, "ldaps://dc1.lab.test", true), None, "already on");
        assert_eq!(password_needed(&skipping, "ldaps://dc1.lab.test", false), None, "turned off is safer");
    }

    #[tokio::test]
    async fn a_new_address_without_the_password_is_refused_and_logged() {
        let pool = pool().await;
        assert!(matches!(edit_server(&pool, "alice", 1, &form("ldaps://evil.example", "", false)).await, Edited::NeedsPassword));
        let s = stored(&pool).await;
        assert_eq!((s.name.as_str(), s.ldap_url.as_str()), ("LAB", "ldaps://dc1.lab.test"), "nothing saved");
        assert_eq!(last_audit(&pool).await, ("failure".into(), Some("The LDAP URL changed, so the bind password has to be typed again.".into())));

        assert!(matches!(edit_server(&pool, "alice", 1, &form("ldaps://dc1.lab.test", "", true)).await, Edited::NeedsPassword));
        assert!(!stored(&pool).await.skip_tls);
    }

    #[tokio::test]
    async fn a_new_address_with_the_password_saves_that_password() {
        let pool = pool().await;
        assert!(matches!(edit_server(&pool, "alice", 1, &form("ldaps://dc2.lab.test", "typed-again", false)).await, Edited::Saved));
        let s = stored(&pool).await;
        assert_eq!((s.ldap_url.as_str(), s.bind_password.as_str()), ("ldaps://dc2.lab.test", "typed-again"));
        assert_eq!(last_audit(&pool).await.0, "success");
    }

    #[tokio::test]
    async fn a_new_name_keeps_the_saved_password() {
        let pool = pool().await;
        assert!(matches!(edit_server(&pool, "alice", 1, &form("ldaps://dc1.lab.test", "", false)).await, Edited::Saved));
        let s = stored(&pool).await;
        assert_eq!((s.name.as_str(), s.bind_password.as_str()), ("LAB DC", "saved-secret"));
    }

    #[tokio::test]
    async fn a_server_that_is_gone_is_not_saved() {
        let pool = pool().await;
        assert!(matches!(edit_server(&pool, "alice", 9, &form("ldaps://dc1.lab.test", "", false)).await, Edited::Failed));
    }
}

#[cfg(test)]
mod audit_page_tests {
    use super::{audit_context, page_links, AuditView};
    use crate::models::AuditEntry;
    use tera::Tera;

    pub(super) fn tera() -> Tera {
        let mut t = Tera::new("templates/**/*.html").expect("templates parse");
        t.register_function("app_version", |_: &std::collections::HashMap<String, tera::Value>| {
            Ok(tera::Value::String("test".to_string()))
        });
        t
    }

    fn entry(id: i64, target: &str) -> AuditEntry {
        AuditEntry {
            id,
            ts: 1_795_000_000,
            actor: "alice".into(),
            action: "user.disable".into(),
            target: target.into(),
            server_id: Some(2),
            server_name: Some("LAB".into()),
            result: "success".into(),
            detail: None,
        }
    }

    fn render(view: &AuditView, page: i64, entries: Vec<AuditEntry>, total: i64) -> String {
        let c = audit_context(view, view.failures == "1", page, entries, total, None);
        tera().render("audit.html", &c).map_err(|e| format!("{e:?}")).unwrap()
    }

    #[test]
    fn page_links_show_the_ends_and_the_neighbours() {
        assert_eq!(page_links(1, 1), vec![1]);
        assert_eq!(page_links(1, 4), vec![1, 2, 3, 4]);
        assert_eq!(page_links(10, 114), vec![1, 0, 8, 9, 10, 11, 12, 0, 114]);
    }

    #[test]
    fn page_links_keep_the_search_and_the_filter() {
        let view = AuditView { q: "group & co".into(), failures: "1".into(), page: "2".into() };
        let html = render(&view, 2, (0..100).map(|i| entry(i, "x")).collect(), 250);
        let at = html.find(r#"aria-label="Next page""#).map(|i| &html[i.saturating_sub(120)..i]).unwrap_or("");
        assert!(html.contains(r#"href="&#x2F;audit?q=group%20%26%20co&amp;failures=1&amp;page=3""#), "next page link: {at}");
        assert!(html.contains(r#"value="group &amp; co""#), "the search box keeps the search");
        assert!(html.contains("101–200 of 250"));
        assert!(!html.contains("onchange="), "no inline handlers");
    }

    #[test]
    fn short_logs_have_no_pager_and_empty_searches_say_so() {
        let html = render(&AuditView::default(), 1, vec![entry(1, "bob")], 1);
        assert!(!html.contains(r#"aria-label="Next page""#), "no pager");
        assert!(html.contains("Every action, newest first"));
        let html = render(&AuditView { q: "nothing".into(), ..Default::default() }, 1, vec![], 0);
        assert!(html.contains("No action matches"));
        let html = render(&AuditView::default(), 1, vec![], 0);
        assert!(html.contains("No actions recorded yet"));
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    /// The Audit Log page's context with nothing in the log, for other pages' tests.
    pub fn empty_audit_context() -> tera::Context {
        super::audit_context(&super::AuditView::default(), false, 1, Vec::new(), 0, None)
    }
}
