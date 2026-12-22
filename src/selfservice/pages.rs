//! The self-service site's pages: sign-in, the home page, and changing a
//! password, at sign-in too when it has expired.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{ConnectInfo, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use serde::Deserialize;
use sqlx::SqlitePool;
use tera::{Context, Tera};
use tokio::time::Instant;

use super::directory::{self, Bind, Change, Domain, Typed, User};
use super::guard;
use super::session::{self, Session};
use crate::{db, ldap};

#[derive(Clone)]
pub struct SsState {
    pub db: SqlitePool,
    pub tera: Arc<Tera>,
}

pub fn router(state: SsState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/sign-in", get(sign_in_page).post(sign_in))
        .route("/sign-in/change", post(change_at_sign_in))
        .route("/password", post(change_password))
        .route("/sign-out", post(sign_out))
        .route("/healthz", get(|| async { "ok" }))
        .route("/static/*path", get(crate::assets::serve))
        .layer(middleware::from_fn(only_safe_requests))
        .layer(middleware::map_response(headers))
        .with_state(state)
}

// ── every request ────────────────────────────────────────────────────────────

const NEEDS_HTTPS: &str = "Self-service is only served over HTTPS, because people type their passwords here. \
    Open it with https://, or ask whoever runs it to put it behind a proxy that serves HTTPS.";

/// Only over HTTPS, and only changes sent from these pages: another port on
/// the same host is the same site to a browser, so SameSite does not stop
/// EasyDC's pages, or another site there, from posting here.
async fn only_safe_requests(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if path != "/healthz" && !path.starts_with("/static/") && !crate::auth::via_https(request.headers()) {
        return (StatusCode::FORBIDDEN, NEEDS_HTTPS).into_response();
    }
    if let Err(reason) = crate::origin::check(request.method(), request.headers()) {
        let reason = reason.replace("open EasyDC and do it there", "open self-service and do it there");
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    next.run(request).await
}

/// As EasyDC's pages, and nothing kept: these pages show a person's details.
async fn headers(mut response: Response) -> Response {
    use axum::http::HeaderValue;
    let h = response.headers_mut();
    for (name, value) in [
        ("x-frame-options", "DENY"),
        ("content-security-policy", "frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    response
}

fn render(state: &SsState, name: &str, ctx: &Context) -> Response {
    match state.tera.render(name, ctx) {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("self-service page {name}: {e:?}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Self-service could not show this page.").into_response()
        }
    }
}

fn address(info: &Option<ConnectInfo<SocketAddr>>) -> String {
    info.as_ref().map(|c| c.0.ip().to_string()).unwrap_or_else(|| "unknown".into())
}

/// Every answer to a password takes at least this long, so how fast it
/// comes does not tell an unknown name from a wrong password.
const ANSWER_AFTER: Duration = Duration::from_millis(1200);

async fn in_steady_time<T>(work: impl std::future::Future<Output = T>) -> T {
    let started = Instant::now();
    let out = work.await;
    tokio::time::sleep_until(started + ANSWER_AFTER).await;
    out
}

const REFUSED: &str = "The name or password is wrong, or this account cannot use self-service.";
const LOCKED: &str = "This account is locked after too many wrong passwords. It unlocks by itself after a while, \
    or the help desk can unlock it.";
const NOT_ALLOWED: &str = "This account may not change its own password. Ask the help desk.";

fn wait_text(secs: i64) -> String {
    format!("Too many wrong passwords. Wait {}, then try again.", guard::minutes(secs))
}

fn domain_names(domains: &[Domain]) -> Vec<String> {
    domains.iter().map(Domain::dns_name).collect()
}

// ── who is asking ────────────────────────────────────────────────────────────

/// An account found from what someone typed, with a connection to the DC
/// that found it, as self-service's own account.
struct Found {
    domain: Domain,
    conn: ldap::Conn,
    base_dn: String,
    url: String,
    user: User,
    key: String,
}

enum Lookup {
    Found(Box<Found>),
    Refused,
    Wait(i64),
    NeedDomain,
    Unavailable(String),
}

/// Find the account a typed name means, and whether it may try a password
/// now. Counts nothing: the caller does, once the password is checked.
async fn look_up(db: &SqlitePool, typed: &str, addr: &str, now: i64) -> Lookup {
    let addr_key = guard::address_key(addr);
    if let Some(w) = guard::wait(&[&addr_key], now) {
        return Lookup::Wait(w);
    }
    let domains = directory::domains(db).await;
    let name_key = guard::name_key(typed);
    let Some(t) = directory::parse(typed) else {
        guard::failed(&name_key, None, addr, now);
        return Lookup::Refused;
    };
    let candidates = directory::candidates(&domains, &t).await;
    if candidates.is_empty() && matches!(t, Typed::Plain(_)) && domains.len() > 1 {
        return Lookup::NeedDomain;
    }
    let mut trouble = None;
    for (domain, filter) in candidates {
        let limited = domain.limited();
        let (mut conn, base_dn) = match ldap::open(&limited).await {
            Ok(c) => c,
            Err(e) => {
                trouble = Some(e);
                continue;
            }
        };
        match directory::find_user(&mut conn, &base_dn, &filter).await {
            Ok(Some(user)) => {
                let url = conn.url(&limited);
                let key = guard::account_key(domain.server.id, &user.guid);
                return Lookup::Found(Box::new(Found { domain, conn, base_dn, url, user, key }));
            }
            Ok(None) => {}
            Err(e) => trouble = Some(e),
        }
    }
    if let Some(e) = trouble {
        return Lookup::Unavailable(e);
    }
    // Nobody has this name: it is counted as if it were someone's.
    if let Some(w) = guard::wait(&[&name_key], now) {
        return Lookup::Wait(w);
    }
    guard::failed(&name_key, None, addr, now);
    Lookup::Refused
}

/// Whether the account may try a password now: it may use self-service, and
/// one more wrong password would not lock it. Ok carries its lockout rules.
async fn may_try(f: &mut Found, addr: &str, now: i64) -> Result<(guard::Lockout, ldap::PasswordPolicy), Lookup> {
    if let Some(w) = guard::wait(&[&f.key, &guard::address_key(addr)], now) {
        return Err(Lookup::Wait(w));
    }
    match directory::may_use(&mut f.conn, &f.base_dn, &f.domain, &f.user).await {
        Ok(true) => {}
        Ok(false) => {
            // Not tried against the DC at all, but slowed like any other.
            guard::failed(&f.key, None, addr, now);
            return Err(Lookup::Refused);
        }
        Err(e) => return Err(Lookup::Unavailable(e)),
    }
    let policy = directory::policy(&mut f.conn, &f.base_dn, &f.user).await.map_err(Lookup::Unavailable)?;
    let rules = directory::lockout(&policy);
    // A locked account counts no more wrong passwords, and the right one says so.
    if !f.user.locked
        && let Some(w) = guard::dc_wait(rules, f.user.bad_pwd_count, f.user.bad_password_time, now)
    {
        return Err(Lookup::Wait(w));
    }
    Ok((rules, policy))
}

fn lookup_message(l: &Lookup, domains: &[String]) -> String {
    match l {
        Lookup::Found(_) | Lookup::Refused => REFUSED.to_string(),
        Lookup::Wait(w) => wait_text(*w),
        Lookup::NeedDomain => format!("Type your name with your domain, such as name@{}.", domains.first().map_or("domain", |d| d.as_str())),
        Lookup::Unavailable(e) => format!("Self-service could not reach the domain just now. Try again in a minute. ({e})"),
    }
}

// ── sign-in ──────────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SignInQuery {
    ended: String,
    out: String,
}

async fn sign_in_context(db: &SqlitePool) -> (Context, bool) {
    let domains = directory::domains(db).await;
    let mut ctx = Context::new();
    ctx.insert("domains", &domain_names(&domains));
    (ctx, !domains.is_empty())
}

async fn sign_in_page(State(state): State<SsState>, Query(q): Query<SignInQuery>) -> Response {
    let (mut ctx, open) = sign_in_context(&state.db).await;
    if !open {
        return render(&state, "ss_closed.html", &ctx);
    }
    if !q.ended.is_empty() {
        ctx.insert("notice", "Your session ended. Sign in again.");
    } else if !q.out.is_empty() {
        ctx.insert("notice", "You have signed out.");
    }
    render(&state, "ss_sign_in.html", &ctx)
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SignInForm {
    username: String,
    password: String,
}

enum SignedIn {
    Session(String),
    MustChange(bool),
    Refused(String),
}

async fn sign_in(
    State(state): State<SsState>,
    info: Option<ConnectInfo<SocketAddr>>,
    Form(f): Form<SignInForm>,
) -> Response {
    let (mut ctx, open) = sign_in_context(&state.db).await;
    if !open {
        return render(&state, "ss_closed.html", &ctx);
    }
    let addr = address(&info);
    let domains: Vec<String> = ctx.get("domains").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        let mut found = match look_up(&state.db, &f.username, &addr, now).await {
            Lookup::Found(found) => found,
            other => return SignedIn::Refused(lookup_message(&other, &domains)),
        };
        let rules = match may_try(&mut found, &addr, now).await {
            Ok((rules, _)) => rules,
            Err(other) => return SignedIn::Refused(lookup_message(&other, &domains)),
        };
        let limited = found.domain.limited();
        match directory::check_password(&limited, &found.url, &found.user.dn, &f.password).await {
            Ok(Bind::Right) => {
                guard::succeeded(&found.key);
                let s = Session {
                    server_id: found.domain.server.id,
                    guid: found.user.guid.clone(),
                    username: found.user.name.clone(),
                    pwd_last_set: found.user.pwd_last_set,
                    changed_here: 0,
                    created_at: now,
                    last_seen: now,
                };
                match session::start(&state.db, &s).await {
                    Ok(token) => SignedIn::Session(token),
                    Err(e) => SignedIn::Refused(format!("Self-service could not start a session: {e}")),
                }
            }
            Ok(Bind::MustChange(expired)) => {
                guard::succeeded(&found.key);
                SignedIn::MustChange(expired)
            }
            Ok(Bind::Locked) => SignedIn::Refused(LOCKED.into()),
            Ok(Bind::Wrong) => {
                guard::failed(&found.key, Some(rules), &addr, now);
                SignedIn::Refused(REFUSED.into())
            }
            Ok(Bind::Closed) => SignedIn::Refused(REFUSED.into()),
            Err(e) => SignedIn::Refused(lookup_message(&Lookup::Unavailable(e), &domains)),
        }
    })
    .await;
    match outcome {
        SignedIn::Session(token) => {
            let mut r = Redirect::to("/").into_response();
            r.headers_mut().insert(header::SET_COOKIE, session::cookie(&token));
            r
        }
        SignedIn::MustChange(expired) => {
            ctx.insert("username", f.username.trim());
            ctx.insert("expired", &expired);
            render(&state, "ss_change.html", &ctx)
        }
        SignedIn::Refused(why) => {
            ctx.insert("username", f.username.trim());
            ctx.insert("error", &why);
            render(&state, "ss_sign_in.html", &ctx)
        }
    }
}

// ── changing a password ──────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct PasswordForm {
    username: String,
    old: String,
    new: String,
    confirm: String,
}

/// What is wrong with the new password before the DC is asked, if anything.
fn first_look(f: &PasswordForm) -> Option<&'static str> {
    if f.new.is_empty() {
        Some("Type the new password.")
    } else if f.new != f.confirm {
        Some("The two new passwords are not the same.")
    } else if f.new == f.old {
        Some("The new password must be different from the current one.")
    } else {
        None
    }
}

enum Changed {
    Done(i64),
    Refused(String),
}

/// Send the change for a found account, counting a wrong old password.
async fn send_change(db: &SqlitePool, found: &mut Found, rules: guard::Lockout, f: &PasswordForm, addr: &str, now: i64) -> Changed {
    let result = directory::change_password(&mut found.conn, &found.user.dn, &f.old, &f.new).await;
    let outcome = match &result {
        Ok(Change::Done) => {
            guard::succeeded(&found.key);
            // Read back from the same DC, which has the new password at once.
            match directory::user_by_guid(&mut found.conn, &found.base_dn, &found.user.guid).await {
                Ok(Some(u)) => Changed::Done(u.pwd_last_set),
                _ => Changed::Done(found.user.pwd_last_set),
            }
        }
        Ok(Change::WrongOld) => {
            guard::failed(&found.key, Some(rules), addr, now);
            Changed::Refused(REFUSED.into())
        }
        Ok(Change::Rules(why)) => Changed::Refused(why.clone()),
        Ok(Change::Locked) => Changed::Refused(LOCKED.into()),
        Ok(Change::NotAllowed) => Changed::Refused(NOT_ALLOWED.into()),
        Err(e) => Changed::Refused(format!("Self-service could not reach the domain just now. Try again in a minute. ({e})")),
    };
    // The audit log is for admins: it names the reason the page keeps vague.
    let logged: Result<(), String> = match (&outcome, &result) {
        (Changed::Done(_), _) => Ok(()),
        (_, Ok(Change::WrongOld)) => Err("The current password typed was wrong.".into()),
        (Changed::Refused(why), _) => Err(why.clone()),
    };
    let actor = format!("{} (self-service)", found.user.name);
    db::log_action(db, &actor, "selfservice.password", &found.user.dn, Some(found.domain.server.id), &logged).await;
    outcome
}

/// The form shown when the password has expired or must be changed: no
/// session yet, so the current password is typed again.
async fn change_at_sign_in(
    State(state): State<SsState>,
    info: Option<ConnectInfo<SocketAddr>>,
    Form(f): Form<PasswordForm>,
) -> Response {
    let (mut ctx, open) = sign_in_context(&state.db).await;
    if !open {
        return render(&state, "ss_closed.html", &ctx);
    }
    ctx.insert("username", f.username.trim());
    if let Some(why) = first_look(&f) {
        ctx.insert("error", why);
        return render(&state, "ss_change.html", &ctx);
    }
    let addr = address(&info);
    let domains: Vec<String> = ctx.get("domains").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        let mut found = match look_up(&state.db, &f.username, &addr, now).await {
            Lookup::Found(found) => found,
            other => return Err(lookup_message(&other, &domains)),
        };
        let (rules, policy) = may_try(&mut found, &addr, now).await.map_err(|l| lookup_message(&l, &domains))?;
        match send_change(&state.db, &mut found, rules, &f, &addr, now).await {
            Changed::Done(pwd_last_set) => {
                let s = Session {
                    server_id: found.domain.server.id,
                    guid: found.user.guid.clone(),
                    username: found.user.name.clone(),
                    pwd_last_set,
                    changed_here: now,
                    created_at: now,
                    last_seen: now,
                };
                session::start(&state.db, &s).await.map_err(|e| format!("Your password was changed. Sign in with the new one. ({e})"))
            }
            Changed::Refused(why) => Err(format!("{why}{}", rules_hint(&why, &policy))),
        }
    })
    .await;
    match outcome {
        Ok(token) => {
            let mut r = Redirect::to("/?changed=1").into_response();
            r.headers_mut().insert(header::SET_COOKIE, session::cookie(&token));
            r
        }
        Err(why) => {
            ctx.insert("error", &why);
            render(&state, "ss_change.html", &ctx)
        }
    }
}

/// After a refusal for the rules, the rules themselves, briefly.
fn rules_hint(why: &str, p: &ldap::PasswordPolicy) -> String {
    if why == REFUSED || why == LOCKED || why == NOT_ALLOWED || why.starts_with("Self-service") || why.starts_with("Too many") {
        return String::new();
    }
    let mut parts = Vec::new();
    if p.min_length > 0 {
        parts.push(format!("at least {} characters", p.min_length));
    }
    if p.complexity {
        parts.push("three of capital letters, small letters, digits and symbols".into());
    }
    if p.history > 0 {
        parts.push(format!("not one of your last {}", p.history));
    }
    if p.min_age_days > 0 {
        parts.push(format!("kept at least {} day{} before changing it again", p.min_age_days, if p.min_age_days == 1 { "" } else { "s" }));
    }
    if parts.is_empty() { String::new() } else { format!(" The rules: {}.", parts.join("; ")) }
}

// ── signed in ────────────────────────────────────────────────────────────────

/// The signed-in person: their session, still good, and the account as the
/// DC has it now. A session ends when the password changes elsewhere, or
/// the account is disabled, moved out of the chosen OUs or turned away.
struct Me {
    token: String,
    session: Session,
    found: Found,
}

async fn me(state: &SsState, headers: &HeaderMap) -> Result<Me, Box<Response>> {
    let to_sign_in = |ended: bool| {
        let mut r = Redirect::to(if ended { "/sign-in?ended=1" } else { "/sign-in" }).into_response();
        r.headers_mut().insert(header::SET_COOKIE, session::clear_cookie());
        r
    };
    let Some(token) = session::token(headers) else { return Err(Box::new(Redirect::to("/sign-in").into_response())) };
    let Some(s) = session::find(&state.db, &token).await else { return Err(Box::new(to_sign_in(true))) };
    let now = db::unix_now();
    let end = || async {
        session::end(&state.db, &token).await;
        to_sign_in(true)
    };
    if session::expired(&s, now) {
        return Err(Box::new(end().await));
    }
    let Some(domain) = directory::domain(&state.db, s.server_id).await else { return Err(Box::new(end().await)) };
    let limited = domain.limited();
    let (mut conn, base_dn) = match ldap::open(&limited).await {
        Ok(c) => c,
        Err(e) => {
            let mut ctx = Context::new();
            ctx.insert("error", &format!("Self-service could not reach the domain just now. Try again in a minute. ({e})"));
            return Err(Box::new(render(state, "ss_closed.html", &ctx)));
        }
    };
    let user = match directory::user_by_guid(&mut conn, &base_dn, &s.guid).await {
        Ok(Some(u)) if !u.disabled && domain.settings.covers(&u.dn) && u.pwd_last_set == s.pwd_last_set => u,
        _ => return Err(Box::new(end().await)),
    };
    if now - s.last_seen >= 60 {
        session::touch(&state.db, &token, now).await;
    }
    let url = conn.url(&limited);
    let key = guard::account_key(domain.server.id, &user.guid);
    Ok(Me { token, session: s, found: Found { domain, conn, base_dn, url, user, key } })
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct HomeQuery {
    changed: String,
}

async fn home(State(state): State<SsState>, headers: HeaderMap, Query(q): Query<HomeQuery>) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let done = (!q.changed.is_empty()).then_some("Your password was changed. Use the new one everywhere from now on, on every computer and phone.");
    show_home(&state, &mut me, done, None).await
}

async fn show_home(state: &SsState, me: &mut Me, done: Option<&str>, error: Option<String>) -> Response {
    let f = &mut me.found;
    let mut ctx = Context::new();
    ctx.insert("user", &f.user);
    ctx.insert("domain", &f.domain.dns_name());
    if let Some(t) = f.user.expires {
        ctx.insert("expires", &crate::replication::utc(t));
    }
    if let Ok(p) = directory::policy(&mut f.conn, &f.base_dn, &f.user).await {
        ctx.insert("policy", &p);
    }
    if let Some(d) = done {
        ctx.insert("done", d);
    }
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    render(state, "ss_home.html", &ctx)
}

async fn change_password(
    State(state): State<SsState>,
    headers: HeaderMap,
    info: Option<ConnectInfo<SocketAddr>>,
    Form(f): Form<PasswordForm>,
) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    if let Some(why) = first_look(&f) {
        return show_home(&state, &mut me, None, Some(why.into())).await;
    }
    let addr = address(&info);
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        // The page lists the rules itself.
        let (rules, _) = may_try(&mut me.found, &addr, now).await.map_err(|l| lookup_message(&l, &[]))?;
        match send_change(&state.db, &mut me.found, rules, &f, &addr, now).await {
            Changed::Done(pwd_last_set) => {
                session::changed_password(&state.db, &me.token, &me.session, pwd_last_set, now).await;
                Ok(())
            }
            Changed::Refused(why) => Err(why),
        }
    })
    .await;
    match outcome {
        Ok(()) => Redirect::to("/?changed=1").into_response(),
        Err(why) => show_home(&state, &mut me, None, Some(why)).await,
    }
}

async fn sign_out(State(state): State<SsState>, headers: HeaderMap) -> Response {
    if let Some(token) = session::token(&headers) {
        session::end(&state.db, &token).await;
    }
    let mut r = Redirect::to("/sign-in?out=1").into_response();
    r.headers_mut().insert(header::SET_COOKIE, session::clear_cookie());
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower_service::Service;

    fn tera() -> Arc<Tera> {
        let mut t = Tera::new("templates/**/*.html").expect("templates parse");
        t.register_function("app_version", |_: &std::collections::HashMap<String, tera::Value>| {
            Ok(tera::Value::String("test".to_string()))
        });
        Arc::new(t)
    }

    async fn site() -> (Router, SqlitePool) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        db::init_tables(&pool).await.unwrap();
        (router(SsState { db: pool.clone(), tera: tera() }), pool)
    }

    async fn send(app: &mut Router, method: &str, path: &str, headers: &[(&str, &str)]) -> (StatusCode, String, String) {
        let mut b = axum::http::Request::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let r = app.call(b.body(Body::empty()).unwrap()).await.unwrap();
        let status = r.status();
        let location = r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let body = axum::body::to_bytes(r.into_body(), 100_000).await.unwrap();
        (status, location, String::from_utf8_lossy(&body).to_string())
    }

    const HTTPS: (&str, &str) = ("x-forwarded-proto", "https");

    #[tokio::test]
    async fn only_https_and_only_its_own_pages() {
        let (mut app, _) = site().await;
        let (status, _, body) = send(&mut app, "GET", "/sign-in", &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("only served over HTTPS"));
        assert_eq!(send(&mut app, "GET", "/healthz", &[]).await.0, StatusCode::OK);
        for easydc in ["/login", "/settings", "/servers/1/users", "/account", "/audit"] {
            assert_eq!(send(&mut app, "GET", easydc, &[HTTPS]).await.0, StatusCode::NOT_FOUND, "{easydc}");
        }
    }

    #[tokio::test]
    async fn with_no_domain_turned_on_it_says_so() {
        let (mut app, _) = site().await;
        let (status, _, body) = send(&mut app, "GET", "/sign-in", &[HTTPS]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Self-service is not turned on here"));
        let (_, _, body) = send(&mut app, "POST", "/sign-in", &[HTTPS, ("sec-fetch-site", "same-origin"), ("content-type", "application/x-www-form-urlencoded")]).await;
        assert!(body.contains("not turned on"));
    }

    #[tokio::test]
    async fn a_change_from_another_site_is_refused() {
        let (mut app, _) = site().await;
        // EasyDC's own pages, on another port of the same host, are "same-site".
        for from in ["same-site", "cross-site"] {
            let (status, _, body) = send(&mut app, "POST", "/password", &[HTTPS, ("sec-fetch-site", from)]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{from}");
            assert!(body.contains("open self-service and do it there"), "{body}");
        }
    }

    #[tokio::test]
    async fn an_easydc_session_opens_nothing_here() {
        let (mut app, pool) = site().await;
        let now = db::unix_now();
        sqlx::query("INSERT INTO sessions (token, created_at, last_seen, username) VALUES ('abc', ?, ?, 'admin')")
            .bind(now)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        let (status, location, _) = send(&mut app, "GET", "/", &[HTTPS, ("cookie", "session=abc")]).await;
        assert_eq!((status, location.as_str()), (StatusCode::SEE_OTHER, "/sign-in"));
        // A self-service token that is not a session is no better.
        let fake = format!("{}={}", session::COOKIE, "0".repeat(64));
        let (_, location, _) = send(&mut app, "GET", "/", &[HTTPS, ("cookie", &fake)]).await;
        assert_eq!(location, "/sign-in?ended=1");
    }

    #[test]
    fn a_self_service_session_opens_nothing_in_easydc() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, format!("{}={}", session::COOKIE, "a".repeat(64)).parse().unwrap());
        assert_eq!(crate::auth::extract_session_cookie(&h), None);
    }

    #[test]
    fn the_new_password_is_looked_at_first() {
        let f = |old: &str, new: &str, confirm: &str| {
            first_look(&PasswordForm { username: String::new(), old: old.into(), new: new.into(), confirm: confirm.into() })
        };
        assert_eq!(f("a", "", ""), Some("Type the new password."));
        assert_eq!(f("a", "b", "c"), Some("The two new passwords are not the same."));
        assert_eq!(f("a", "a", "a"), Some("The new password must be different from the current one."));
        assert_eq!(f("a", "b", "b"), None);
        let p = ldap::PasswordPolicy { min_length: 8, complexity: true, history: 24, min_age_days: 1, ..Default::default() };
        assert_eq!(
            rules_hint("The new password is too short.", &p),
            " The rules: at least 8 characters; three of capital letters, small letters, digits and symbols; not one of your last 24; kept at least 1 day before changing it again."
        );
        assert_eq!(rules_hint(REFUSED, &p), "");
    }

    #[test]
    fn the_pages_render() {
        let t = tera();
        let mut c = Context::new();
        c.insert("domains", &vec!["lab.test".to_string(), "lab26.test".to_string()]);
        c.insert("error", REFUSED);
        c.insert("username", "ann");
        let html = t.render("ss_sign_in.html", &c).unwrap();
        assert!(html.contains("name@lab.test") && html.contains(REFUSED) && html.contains(r#"value="ann""#));
        c.insert("expired", &true);
        assert!(t.render("ss_change.html", &c).unwrap().contains(r#"action="/sign-in/change""#));
        let mut c = Context::new();
        c.insert("user", &directory::User { name: "ann".into(), display_name: "Ann Smith".into(), ..Default::default() });
        c.insert("domain", "lab.test");
        c.insert("expires", "2027-01-30 10:00 UTC");
        c.insert("policy", &ldap::PasswordPolicy { min_length: 8, history: 24, ..Default::default() });
        let html = t.render("ss_home.html", &c).unwrap();
        assert!(html.contains("Ann Smith") && html.contains("ann@lab.test") && html.contains("at least 8 characters"));
        assert!(html.contains("It expires on 2027-01-30 10:00 UTC"));
        assert!(!html.contains("app-sidebar"), "none of EasyDC's own page");
    }
}
