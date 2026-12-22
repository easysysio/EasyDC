//! The self-service site's pages: sign-in, the home page, and changing a
//! password, at sign-in too when it has expired.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State},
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
        .route("/details", post(save_details))
        .route("/keys/add", post(add_key))
        .route("/keys/remove", post(remove_key))
        .route("/sign-out", post(sign_out))
        .route("/healthz", get(|| async { "ok" }))
        .route("/static/*path", get(crate::assets::serve))
        // A form here holds a name, passwords or one SSH key: nothing bigger.
        .layer(DefaultBodyLimit::max(64 * 1024))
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

/// Where the request came from, for the limit on wrong passwords per address.
fn address(info: &Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap) -> String {
    info.as_ref().map(|c| super::client_address(c.0.ip(), headers)).unwrap_or_else(|| "unknown".into())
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

/// Also for a locked account: Samba says "locked" whatever the password, so
/// saying so would tell anyone which names are real.
const REFUSED: &str = "The name or password is wrong, the account is locked, or it cannot use self-service.";
const LOCKED: &str = "This account is locked after too many wrong passwords. It unlocks by itself after a while, \
    or the help desk can unlock it.";
const NOT_ALLOWED: &str = "This account may not change its own password. Ask the help desk.";

/// What the page says when the DC could not be asked. The DC's own words go
/// to EasyDC's log, not to whoever is at the page, who may not be signed in.
const UNREACHABLE: &str = "Self-service could not reach the domain just now. Try again in a minute.";

fn unreachable(e: &str) -> String {
    tracing::warn!("self-service: {e}");
    UNREACHABLE.into()
}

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

/// Find the account a typed name means. A name nobody has is counted as a
/// wrong password, with the domain's own lockout rules; an account's
/// password is counted by the caller, once it is checked.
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
    let (candidates, mut trouble) = directory::candidates(&domains, &t).await;
    if candidates.is_empty() && trouble.is_none() && matches!(t, Typed::Plain(_)) && domains.len() > 1 {
        return Lookup::NeedDomain;
    }
    let mut rules = None;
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
            Ok(None) => {
                if rules.is_none() {
                    rules = Some(directory::domain_rules(&mut conn, &base_dn).await);
                }
            }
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
    guard::failed(&name_key, rules, addr, now);
    Lookup::Refused
}

/// Leave to try a password: the account's lockout rules and password
/// policy, and its turn, which is held until the answer is counted.
struct Try {
    rules: guard::Lockout,
    policy: ldap::PasswordPolicy,
    _turn: guard::Turn,
}

/// Whether the account may try a password now: it may use self-service, and
/// one more wrong password would not lock it. Tries for one account go one
/// at a time, each with the account as the DC has it once its turn comes.
async fn may_try(f: &mut Found, addr: &str, now: i64) -> Result<Try, Lookup> {
    if let Some(w) = guard::wait(&[&f.key, &guard::address_key(addr)], now) {
        return Err(Lookup::Wait(w));
    }
    let turn = guard::take_turn(&f.key, addr).await.map_err(Lookup::Wait)?;
    match directory::user_by_guid(&mut f.conn, &f.base_dn, &f.user.guid).await {
        Ok(Some(user)) => f.user = user,
        Ok(None) => return Err(refuse(f, addr, now).await),
        Err(e) => return Err(Lookup::Unavailable(e)),
    }
    match directory::may_use(&mut f.conn, &f.base_dn, &f.domain, &f.user).await {
        Ok(true) => {}
        // Not tried against the DC at all, but counted like a name nobody has.
        Ok(false) => return Err(refuse(f, addr, now).await),
        Err(e) => return Err(Lookup::Unavailable(e)),
    }
    let policy = match directory::policy(&mut f.conn, &f.base_dn, &f.user).await {
        Ok(p) => p,
        // The password is not tried. Said like a refusal, and logged for the admin.
        Err(e) if e == directory::UNREADABLE_PSO => {
            tracing::warn!("self-service: {} ({}): {e}", f.user.name, f.user.pso);
            return Err(refuse(f, addr, now).await);
        }
        Err(e) => return Err(Lookup::Unavailable(e)),
    };
    let rules = directory::lockout(&policy);
    if rules.allowed().is_none() {
        tracing::warn!("self-service: {} is locked after one wrong password, so no password of it is tried", f.user.name);
        return Err(refuse(f, addr, now).await);
    }
    // A locked account counts no more wrong passwords.
    if !f.user.locked
        && let Some(w) = guard::dc_wait(rules, f.user.bad_pwd_count, f.user.bad_password_time, now)
    {
        return Err(Lookup::Wait(w));
    }
    Ok(Try { rules, policy, _turn: turn })
}

/// Refused without trying the password, and counted as a name nobody has
/// would be.
async fn refuse(f: &mut Found, addr: &str, now: i64) -> Lookup {
    let rules = directory::domain_rules(&mut f.conn, &f.base_dn).await;
    guard::failed(&f.key, Some(rules), addr, now);
    Lookup::Refused
}

fn lookup_message(l: &Lookup, domains: &[String]) -> String {
    match l {
        Lookup::Found(_) | Lookup::Refused => REFUSED.to_string(),
        Lookup::Wait(w) => wait_text(*w),
        Lookup::NeedDomain => format!("Type your name with your domain, such as name@{}.", domains.first().map_or("domain", |d| d.as_str())),
        Lookup::Unavailable(e) => unreachable(e),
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
    headers: HeaderMap,
    info: Option<ConnectInfo<SocketAddr>>,
    Form(f): Form<SignInForm>,
) -> Response {
    let (mut ctx, open) = sign_in_context(&state.db).await;
    if !open {
        return render(&state, "ss_closed.html", &ctx);
    }
    let addr = address(&info, &headers);
    let domains: Vec<String> = ctx.get("domains").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        let mut found = match look_up(&state.db, &f.username, &addr, now).await {
            Lookup::Found(found) => found,
            other => return SignedIn::Refused(lookup_message(&other, &domains)),
        };
        let t = match may_try(&mut found, &addr, now).await {
            Ok(t) => t,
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
                    Err(e) => SignedIn::Refused(unreachable(&format!("could not start a session: {e}"))),
                }
            }
            Ok(Bind::MustChange(expired)) => {
                guard::succeeded(&found.key);
                SignedIn::MustChange(expired)
            }
            // "Locked" comes whatever the password, and "disabled" only for
            // the right one: both are answered and counted as a wrong one.
            Ok(Bind::Wrong | Bind::Locked | Bind::Closed) => {
                guard::failed(&found.key, Some(t.rules), &addr, now);
                SignedIn::Refused(REFUSED.into())
            }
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
    /// The account's new pwdLastSet, or [`session::UNKNOWN_PWD_LAST_SET`]
    /// if it could not be read back.
    Done(i64),
    Refused(String),
}

/// Send the change for a found account, counting a wrong old password. Not
/// `signed_in`, "locked" and "may not change it" are said like a wrong
/// password: neither depends on the password typed.
async fn send_change(db: &SqlitePool, found: &mut Found, rules: guard::Lockout, f: &PasswordForm, addr: &str, now: i64, signed_in: bool) -> Changed {
    let result = directory::change_password(&mut found.conn, &found.user.dn, &f.old, &f.new).await;
    let outcome = match &result {
        Ok(Change::Done) => {
            guard::succeeded(&found.key);
            // Read back from the same DC, which has the new password at once.
            // If it cannot be, the next request reads it: the old value would
            // end the session at once, as if the password had changed elsewhere.
            let mut learned = session::UNKNOWN_PWD_LAST_SET;
            for _ in 0..2 {
                if let Ok(Some(u)) = directory::user_by_guid(&mut found.conn, &found.base_dn, &found.user.guid).await {
                    learned = u.pwd_last_set;
                    break;
                }
            }
            Changed::Done(learned)
        }
        Ok(Change::WrongOld) => {
            guard::failed(&found.key, Some(rules), addr, now);
            Changed::Refused(REFUSED.into())
        }
        Ok(Change::Rules(why)) => Changed::Refused(why.clone()),
        Ok(Change::Locked | Change::NotAllowed) if !signed_in => {
            guard::failed(&found.key, Some(rules), addr, now);
            Changed::Refused(REFUSED.into())
        }
        Ok(Change::Locked) => {
            guard::failed(&found.key, Some(rules), addr, now);
            Changed::Refused(LOCKED.into())
        }
        Ok(Change::NotAllowed) => Changed::Refused(NOT_ALLOWED.into()),
        Ok(Change::Other(dc)) if signed_in => Changed::Refused(format!("The DC refused the new password ({dc}).")),
        Ok(Change::Other(dc)) => {
            tracing::warn!("self-service: the DC refused {}'s new password: {dc}", found.user.name);
            Changed::Refused("The DC refused the new password.".into())
        }
        Err(e) => Changed::Refused(unreachable(e)),
    };
    // The audit log is for admins: it names the reason the page keeps vague.
    let logged: Result<(), String> = match (&outcome, &result) {
        (Changed::Done(_), _) => Ok(()),
        (_, Ok(Change::WrongOld)) => Err("The current password typed was wrong.".into()),
        (_, Ok(Change::Locked)) => Err("The account is locked.".into()),
        (_, Ok(Change::NotAllowed)) => Err("The account may not change its own password.".into()),
        (_, Ok(Change::Other(dc))) => Err(format!("The DC refused the new password ({dc}).")),
        (_, Err(e)) => Err(e.clone()),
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
    headers: HeaderMap,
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
    let addr = address(&info, &headers);
    let domains: Vec<String> = ctx.get("domains").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        let mut found = match look_up(&state.db, &f.username, &addr, now).await {
            Lookup::Found(found) => found,
            other => return Err(lookup_message(&other, &domains)),
        };
        let t = may_try(&mut found, &addr, now).await.map_err(|l| lookup_message(&l, &domains))?;
        match send_change(&state.db, &mut found, t.rules, &f, &addr, now, false).await {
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
                session::start(&state.db, &s).await.map_err(|e| {
                    tracing::warn!("self-service: could not start a session: {e}");
                    "Your password was changed. Sign in with the new one.".to_string()
                })
            }
            Changed::Refused(why) => Err(format!("{why}{}", rules_hint(&why, &t.policy))),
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
    let tokens = session::tokens(headers);
    if tokens.is_empty() {
        return Err(Box::new(Redirect::to("/sign-in").into_response()));
    }
    let Some((token, mut s)) = session::find_any(&state.db, &tokens).await else { return Err(Box::new(to_sign_in(true))) };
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
            ctx.insert("error", &unreachable(&e));
            return Err(Box::new(render(state, "ss_closed.html", &ctx)));
        }
    };
    // A change made here whose result could not be read back: the DC's
    // value now is the one it made.
    let learning = s.pwd_last_set == session::UNKNOWN_PWD_LAST_SET && s.changed_here > 0;
    let user = match directory::user_by_guid(&mut conn, &base_dn, &s.guid).await {
        Ok(Some(u))
            if !u.closed(now) && domain.settings.covers(&u.dn) && (u.pwd_last_set == s.pwd_last_set || (learning && u.pwd_last_set > 0)) =>
        {
            u
        }
        Ok(_) => return Err(Box::new(end().await)),
        // The DC did not answer: the session is still good.
        Err(e) => {
            let mut ctx = Context::new();
            ctx.insert("error", &unreachable(&e));
            return Err(Box::new(render(state, "ss_closed.html", &ctx)));
        }
    };
    if learning {
        session::learned_pwd_last_set(&state.db, &token, user.pwd_last_set).await;
        s.pwd_last_set = user.pwd_last_set;
    }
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
    saved: String,
}

fn done_message(q: &HomeQuery, keys: bool) -> Option<&'static str> {
    if !q.changed.is_empty() {
        return Some(if keys {
            "Your password was changed. Use the new one everywhere from now on, on every computer and phone. \
             SSH keys keep working after a password change: check yours below, and remove any you do not know."
        } else {
            "Your password was changed. Use the new one everywhere from now on, on every computer and phone."
        });
    }
    match q.saved.as_str() {
        "details" => Some("Your details were saved."),
        "key" => Some("The key was added. Linux servers that take keys from the directory accept it within a few minutes."),
        "key_removed" => Some("The key was removed. Linux servers stop accepting it within a few minutes."),
        _ => None,
    }
}

async fn home(State(state): State<SsState>, headers: HeaderMap, Query(q): Query<HomeQuery>) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let keys = keys_here(&mut me.found).await;
    let done = done_message(&q, keys);
    show_home(&state, &mut me, done, None).await
}

/// How long Samba still takes the old password after a change, its "old
/// password allowed period": 60 minutes unless smb.conf says otherwise.
const OLD_PASSWORD_HOUR: i64 = 60 * 60;

/// Until when no key may be added: an hour after the password's last change,
/// when whoever knew the old one could still have signed in with it, and a
/// few minutes more in case the DC's clock is behind EasyDC's. Not in the
/// session that made that change, which typed the new one.
fn keys_closed_until(user: &User, s: &Session, now: i64) -> Option<i64> {
    let changed = directory::ticks_to_unix(user.pwd_last_set);
    let until = changed + OLD_PASSWORD_HOUR + guard::CLOCK_MARGIN;
    (changed > 0 && now < until && s.changed_here == 0).then_some(until)
}

/// Whether this person's SSH keys are in self-service: never an admin's,
/// even where admins may sign in. A key keeps working after the password
/// changes, so one added with a stolen password would outlive it.
async fn keys_here(f: &mut Found) -> bool {
    if !f.domain.settings.ssh_keys || !f.domain.settings.admins {
        return f.domain.settings.ssh_keys;
    }
    match directory::is_admin(&mut f.conn, &f.base_dn, &f.user).await {
        Ok(admin) => !admin,
        Err(e) => {
            tracing::warn!("self-service: could not tell whether {} is an admin, so its SSH keys are left out: {e}", f.user.name);
            false
        }
    }
}

async fn show_home(state: &SsState, me: &mut Me, done: Option<&str>, error: Option<String>) -> Response {
    let now = db::unix_now();
    let closed = keys_closed_until(&me.found.user, &me.session, now);
    let f = &mut me.found;
    let mut ctx = Context::new();
    ctx.insert("user", &f.user);
    ctx.insert("domain", &f.domain.dns_name());
    ctx.insert("max_keys", &crate::sshkey::MAX_KEYS);
    if keys_here(f).await {
        match crate::sshkey::list(&mut f.conn, &f.user.dn).await {
            Ok(keys) => ctx.insert("keys", &keys),
            Err(e) => {
                tracing::warn!("self-service: the SSH keys of {} could not be read: {e}", f.user.name);
                ctx.insert("keys_error", "Your SSH keys could not be read just now. Try again in a minute.");
            }
        }
        if let Some(until) = closed {
            ctx.insert("keys_closed_until", &crate::replication::utc(until));
        }
    }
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
    let addr = address(&info, &headers);
    let outcome = in_steady_time(async {
        let now = db::unix_now();
        // The page lists the rules itself.
        let t = may_try(&mut me.found, &addr, now).await.map_err(|l| lookup_message(&l, &[]))?;
        match send_change(&state.db, &mut me.found, t.rules, &f, &addr, now, true).await {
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

/// Asked before every change: the account may still use self-service.
async fn still_allowed(me: &mut Me) -> Result<(), String> {
    let f = &mut me.found;
    match directory::may_use(&mut f.conn, &f.base_dn, &f.domain, &f.user).await {
        Ok(true) => Ok(()),
        Ok(false) => Err("This account can no longer use self-service. Ask the help desk.".into()),
        Err(e) => Err(unreachable(&e)),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct DetailsForm {
    phone: String,
    mobile: String,
    office: String,
}

async fn save_details(State(state): State<SsState>, headers: HeaderMap, Form(f): Form<DetailsForm>) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let result: Result<Vec<&str>, String> = async {
        still_allowed(&mut me).await?;
        let (mods, labels) = directory::detail_changes(&me.found.user, [&f.phone, &f.mobile, &f.office])?;
        directory::save_details(&mut me.found.conn, &me.found.user.dn, mods).await?;
        Ok(labels)
    }
    .await;
    match result {
        Ok(labels) if labels.is_empty() => Redirect::to("/?saved=details").into_response(),
        Ok(labels) => {
            let target = format!("{} ({})", me.found.user.dn, labels.join(", "));
            log(&state.db, &me.found, "selfservice.details", &target, &Ok(())).await;
            Redirect::to("/?saved=details").into_response()
        }
        Err(e) => {
            log(&state.db, &me.found, "selfservice.details", &me.found.user.dn.clone(), &Err(e.clone())).await;
            show_home(&state, &mut me, None, Some(e)).await
        }
    }
}

async fn log(db: &SqlitePool, f: &Found, action: &str, target: &str, result: &Result<(), String>) {
    let actor = format!("{} (self-service)", f.user.name);
    db::log_action(db, &actor, action, target, Some(f.domain.server.id), result).await;
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AddKeyForm {
    key: String,
    password: String,
}

async fn add_key(
    State(state): State<SsState>,
    headers: HeaderMap,
    info: Option<ConnectInfo<SocketAddr>>,
    Form(f): Form<AddKeyForm>,
) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    if !keys_here(&mut me.found).await {
        return Redirect::to("/").into_response();
    }
    let addr = address(&info, &headers);
    let result: Result<crate::sshkey::Key, String> = in_steady_time(async {
        let now = db::unix_now();
        if let Some(until) = keys_closed_until(&me.found.user, &me.session, now) {
            return Err(format!(
                "Your password was changed less than an hour ago, and the old one still works until {}. \
                 Keys can be added after that, or right after you change your password here.",
                crate::replication::utc(until)
            ));
        }
        still_allowed(&mut me).await?;
        // The password again: a key keeps working after the password changes.
        let t = may_try(&mut me.found, &addr, now).await.map_err(|l| lookup_message(&l, &[]))?;
        let limited = me.found.domain.limited();
        match directory::check_password(&limited, &me.found.url, &me.found.user.dn, &f.password).await? {
            Bind::Right => guard::succeeded(&me.found.key),
            Bind::Wrong => {
                guard::failed(&me.found.key, Some(t.rules), &addr, now);
                return Err("The password is wrong.".into());
            }
            Bind::Locked => {
                guard::failed(&me.found.key, Some(t.rules), &addr, now);
                return Err(LOCKED.into());
            }
            Bind::MustChange(_) | Bind::Closed => return Err(REFUSED.into()),
        }
        crate::sshkey::add(&mut me.found.conn, &me.found.user.dn, "This account", &f.key).await
    })
    .await;
    let target = match &result {
        Ok(key) => format!("{} ({})", me.found.user.dn, key.fingerprint),
        Err(_) => me.found.user.dn.clone(),
    };
    log(&state.db, &me.found, "selfservice.ssh_key_add", &target, &result.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    match result {
        Ok(_) => Redirect::to("/?saved=key").into_response(),
        Err(e) => show_home(&state, &mut me, None, Some(e)).await,
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RemoveKeyForm {
    fingerprint: String,
}

async fn remove_key(State(state): State<SsState>, headers: HeaderMap, Form(f): Form<RemoveKeyForm>) -> Response {
    let mut me = match me(&state, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    if !keys_here(&mut me.found).await {
        return Redirect::to("/").into_response();
    }
    let result: Result<crate::sshkey::Key, String> = async {
        still_allowed(&mut me).await?;
        crate::sshkey::remove(&mut me.found.conn, &me.found.user.dn, "This account", f.fingerprint.trim()).await
    }
    .await;
    let target = match &result {
        Ok(key) => format!("{} ({})", me.found.user.dn, key.fingerprint),
        Err(_) => me.found.user.dn.clone(),
    };
    log(&state.db, &me.found, "selfservice.ssh_key_remove", &target, &result.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    match result {
        Ok(_) => Redirect::to("/?saved=key_removed").into_response(),
        Err(e) => show_home(&state, &mut me, None, Some(e)).await,
    }
}

async fn sign_out(State(state): State<SsState>, headers: HeaderMap) -> Response {
    for token in session::tokens(&headers) {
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
    fn no_key_is_added_in_the_hour_the_old_password_still_works() {
        // 2026-12-22 08:00 UTC, as AD stores it.
        let changed_unix = 1_797_926_400;
        let ticks = changed_unix * 10_000_000 + 116_444_736_000_000_000;
        let user = User { pwd_last_set: ticks, ..Default::default() };
        let s = Session { server_id: 1, guid: "g".into(), username: "ann".into(), pwd_last_set: ticks, changed_here: 0, created_at: 0, last_seen: 0 };
        let closed = changed_unix + 3600 + guard::CLOCK_MARGIN;
        assert_eq!(keys_closed_until(&user, &s, changed_unix + 60), Some(closed));
        assert_eq!(keys_closed_until(&user, &s, changed_unix + 3600), Some(closed), "the DC's clock may be behind");
        assert_eq!(keys_closed_until(&user, &s, closed), None, "an hour and the margin later");
        let here = Session { changed_here: changed_unix, ..s.clone() };
        assert_eq!(keys_closed_until(&user, &here, changed_unix + 60), None, "the session that made the change typed the new one");
        let must_change = User { pwd_last_set: 0, ..Default::default() };
        assert_eq!(keys_closed_until(&must_change, &s, changed_unix), None);
        let q = |changed: &str, saved: &str| HomeQuery { changed: changed.into(), saved: saved.into() };
        assert!(done_message(&q("1", ""), true).unwrap().contains("check yours below"));
        assert!(!done_message(&q("1", ""), false).unwrap().contains("SSH"));
        assert_eq!(done_message(&q("", "details"), false), Some("Your details were saved."));
        assert_eq!(done_message(&q("", "nonsense"), false), None);
    }

    #[test]
    fn the_home_page_shows_details_and_keys() {
        let t = tera();
        let mut c = Context::new();
        let user = directory::User { name: "ann".into(), phone: "100".into(), title: "Engineer".into(), manager: "Bob Boss".into(), ..Default::default() };
        c.insert("user", &user);
        c.insert("domain", "lab.test");
        c.insert("max_keys", &20);
        let html = t.render("ss_home.html", &c).unwrap();
        assert!(html.contains(r#"name="phone" class="form-control" value="100""#) && html.contains("Engineer") && html.contains("Bob Boss"));
        assert!(!html.contains("SSH keys"), "only where an admin allowed them");
        c.insert("keys", &Vec::<crate::sshkey::Key>::new());
        let html = t.render("ss_home.html", &c).unwrap();
        assert!(html.contains("You have no SSH keys") && html.contains(r#"action="/keys/add""#), "the first key can be added");
        let key = crate::sshkey::Key { kind: "ssh-ed25519".into(), label: "ED25519".into(), fingerprint: "SHA256:abc".into(), comment: "ann@laptop".into(), problem: None };
        c.insert("keys", &vec![key]);
        let html = t.render("ss_home.html", &c).unwrap();
        assert!(html.contains("ann@laptop") && html.contains(r#"value="SHA256:abc""#) && html.contains(r#"action="/keys/add""#));
        c.insert("keys_closed_until", "2026-12-22 09:00 UTC");
        let html = t.render("ss_home.html", &c).unwrap();
        assert!(html.contains("still works until 2026-12-22 09:00 UTC") && !html.contains(r#"action="/keys/add""#));
    }

    #[test]
    fn the_pages_render() {
        let t = tera();
        let mut c = Context::new();
        c.insert("domains", &vec!["lab.test".to_string(), "lab26.test".to_string()]);
        c.insert("error", REFUSED);
        c.insert("username", "ann");
        let html = t.render("ss_sign_in.html", &c).unwrap();
        assert!(html.contains("user@lab.test") && html.contains(REFUSED) && html.contains(r#"value="ann""#));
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
