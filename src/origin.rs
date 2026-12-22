//! Refuses changes sent by another site.
//!
//! A browser adds EasyDC's cookie to any request it sends to EasyDC, whoever
//! wrote the page. `SameSite=Strict` stops that for unrelated sites only: a
//! page on another port of the same host, or on another name in the same
//! domain, is the same *site*, and can post a form here as whoever is signed
//! in. So every request that could change something must come from EasyDC's
//! own pages.
//!
//! The browser says where a request comes from, in headers a page cannot set:
//!
//! 1. `Sec-Fetch-Site` compares the two addresses in the browser itself, so a
//!    proxy that rewrites `Host` does not matter. Browsers send it over HTTPS.
//! 2. Without it, `Origin` must match the address the request came to.
//!
//! With neither, it is not a browser but a script with a cookie of its own.

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};

use crate::{auth, db, AppState};

const OTHER_SITE: &str = "EasyDC refused this change, because it was sent by another site. Nothing was changed. \
    To make the change, open EasyDC and do it there.";

/// Whether this request may go ahead, or why not. Self-service's site uses it too.
pub(crate) fn check(method: &Method, headers: &HeaderMap) -> Result<(), String> {
    // These change nothing: every change in EasyDC is a POST.
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    if let Some(site) = headers.get("sec-fetch-site") {
        // "none" is the person themselves, such as by reloading the page.
        return match site.as_bytes() {
            b"same-origin" | b"none" => Ok(()),
            _ => Err(OTHER_SITE.to_string()),
        };
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    // "null" is a page that hides its address, such as a sandboxed frame.
    let Some((scheme, from)) = origin.to_str().ok().and_then(|o| o.split_once("://")) else {
        return Err(OTHER_SITE.to_string());
    };
    let from = without_default_port(scheme, from);
    // A proxy may put its own name in Host and the browser's in
    // X-Forwarded-Host. Another site's page cannot add that header: the
    // browser would ask EasyDC first, and EasyDC never allows it.
    let matches = [header::HOST.as_str(), "x-forwarded-host"].iter().any(|name| {
        headers
            .get(*name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|to| without_default_port(scheme, to.trim()) == from)
    });
    if matches {
        return Ok(());
    }
    Err(format!(
        "{OTHER_SITE} If you did, and EasyDC is behind a reverse proxy, the proxy must pass on the address and port \
         in your browser ({from}) as Host or X-Forwarded-Host. See \"Behind a reverse proxy\" in the documentation."
    ))
}

/// A host in lowercase, without the port its scheme uses anyway: browsers
/// leave that out, and a proxy may not.
fn without_default_port(scheme: &str, host: &str) -> String {
    let host = host.to_ascii_lowercase();
    let port = if scheme.eq_ignore_ascii_case("https") { ":443" } else { ":80" };
    host.strip_suffix(port).map(str::to_string).unwrap_or(host)
}

/// The check, in front of every page, the sign-in page included: otherwise
/// another site could sign someone in to an account of its choosing.
pub async fn refuse_other_sites(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let Err(reason) = check(request.method(), request.headers()) else {
        return next.run(request).await;
    };
    // Only with a session, where someone's sign-in was used. Without one
    // nothing was at risk, and anyone could fill the audit log.
    if let Some(actor) = auth::signed_in(&state.db, request.headers()).await {
        let path = request.uri().path();
        db::log_action(&state.db, &actor, "access.refused", path, auth::server_in(path), &Err(reason.clone())).await;
    }
    if auth::wants_json(request.headers()) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": reason }))).into_response();
    }
    (StatusCode::FORBIDDEN, reason).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::get, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tower_service::Service;

    fn post(pairs: &[(&'static str, &str)]) -> Result<(), String> {
        check(&Method::POST, &headers(pairs))
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (header::HeaderName::from_static(k), v.parse().unwrap())).collect()
    }

    #[test]
    fn the_browsers_own_answer_comes_first() {
        assert!(post(&[("sec-fetch-site", "same-origin")]).is_ok());
        assert!(post(&[("sec-fetch-site", "none")]).is_ok());
        // Another port or a sibling name: what SameSite=Strict lets through.
        assert!(post(&[("sec-fetch-site", "same-site")]).is_err());
        assert!(post(&[("sec-fetch-site", "cross-site")]).is_err());
        assert!(post(&[("sec-fetch-site", "")]).is_err());
        assert!(post(&[("sec-fetch-site", "something-new")]).is_err());
        // A proxy that puts its own name in Host breaks nothing…
        let proxied = [("sec-fetch-site", "same-origin"), ("origin", "https://dc.example.com"), ("host", "127.0.0.1:3000")];
        assert!(post(&proxied).is_ok());
        // …and an Origin that matches does not overrule the browser.
        let other = [("sec-fetch-site", "same-site"), ("origin", "https://dc.example.com"), ("host", "dc.example.com")];
        assert!(post(&other).is_err());
    }

    #[test]
    fn otherwise_the_origin_must_be_the_address_it_came_to() {
        let at = |origin: &str, host: &str| post(&[("origin", origin), ("host", host)]);
        assert!(at("http://dc1:3000", "dc1:3000").is_ok());
        assert!(at("http://DC1:3000", "dc1:3000").is_ok());
        assert!(at("http://[fd00::1]:3000", "[fd00::1]:3000").is_ok());
        assert!(at("https://dc.example.com", "dc.example.com:443").is_ok());
        assert!(at("http://dc.example.com", "dc.example.com:80").is_ok());
        for other in [
            "http://dc1:4000",
            "http://dc1",
            "http://dc1:30000",
            "http://wiki:3000",
            "http://dc1:3000.evil.example",
            "http://evil.example/dc1:3000",
            "null",
            "",
        ] {
            assert!(at(other, "dc1:3000").is_err(), "{other}");
        }
        assert!(at("https://dc.example.com", "dc.example.com:80").is_err(), "80 is not https's port");
        assert!(at("https://evil.example", "dc.example.com").is_err());
        assert!(post(&[("origin", "http://dc1:3000")]).is_err(), "no Host to match");
    }

    #[test]
    fn a_proxy_can_name_the_browsers_address() {
        let via = |forwarded: &str| {
            post(&[("origin", "http://dc.example.com:8080"), ("host", "127.0.0.1:3000"), ("x-forwarded-host", forwarded)])
        };
        assert!(via("dc.example.com:8080").is_ok());
        assert!(via("dc.example.com:8080, inner.example.com").is_ok());
        assert!(via("dc.example.com").is_err(), "the port is part of it");
        assert!(via("inner.example.com, dc.example.com:8080").is_err(), "the first is the browser's");
        // The way out is in the message.
        let e = post(&[("origin", "http://dc.example.com:8080"), ("host", "dc.example.com")]).unwrap_err();
        assert!(e.contains("dc.example.com:8080") && e.contains("X-Forwarded-Host"), "{e}");
    }

    #[test]
    fn reading_is_open_and_so_are_scripts_without_a_browser() {
        let cross = headers(&[("sec-fetch-site", "cross-site"), ("origin", "https://evil.example"), ("host", "dc1")]);
        for m in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(check(&m, &cross).is_ok(), "{m}: a link from elsewhere still opens");
        }
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(check(&m, &cross).is_err(), "{m}");
        }
        assert!(post(&[("host", "dc1:3000")]).is_ok());
    }

    /// Through the middleware: what is refused never reaches the page, and it
    /// is recorded only against a session that is still good.
    #[tokio::test]
    async fn a_refused_change_goes_no_further() {
        // One connection: each one to :memory: gets a database of its own.
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        db::init_tables(&pool).await.unwrap();
        db::create_account(&pool, "ann", "x", true, &Default::default()).await.unwrap();
        let now = db::unix_now();
        for (token, created) in [("good", now), ("old", now - 30 * 24 * 3600)] {
            sqlx::query("INSERT INTO sessions (token, created_at, last_seen, username) VALUES (?, ?, ?, 'ann')")
                .bind(token)
                .bind(created)
                .bind(created)
                .execute(&pool)
                .await
                .unwrap();
        }
        let state = AppState { db: pool.clone(), tera: Arc::default(), tls: None };
        let reached = Arc::new(AtomicUsize::new(0));
        let count = reached.clone();
        let page = move || {
            count.fetch_add(1, Ordering::SeqCst);
            async { "done" }
        };
        let mut app: Router = Router::new()
            .route("/servers/:id/users/new", get(page.clone()).post(page))
            .layer(axum::middleware::from_fn_with_state(state.clone(), refuse_other_sites))
            .with_state(state);
        let mut send = |method: &str, site: &str, token: &str, accept: &str| {
            let request = Request::builder()
                .method(method)
                .uri("/servers/7/users/new")
                .header("sec-fetch-site", site)
                .header("cookie", format!("session={token}"))
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let answer = app.call(request);
            async move {
                let r = answer.await.unwrap();
                let status = r.status();
                let body = axum::body::to_bytes(r.into_body(), 10_000).await.unwrap();
                (status, String::from_utf8(body.to_vec()).unwrap())
            }
        };
        let logged = || async {
            sqlx::query_as::<_, (String, String, String, Option<i64>)>(
                "SELECT actor, action, target, server_id FROM audit_log ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };

        assert_eq!(send("POST", "same-origin", "good", "text/html").await.0, StatusCode::OK);
        assert_eq!(send("GET", "cross-site", "good", "text/html").await.0, StatusCode::OK);
        assert_eq!(reached.load(Ordering::SeqCst), 2);
        assert!(logged().await.is_empty());

        let (status, body) = send("POST", "same-site", "good", "text/html").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("Nothing was changed"), "{body}");
        let want = ("ann".to_string(), "access.refused".to_string(), "/servers/7/users/new".to_string(), Some(7));
        assert_eq!(logged().await, [want]);

        for token in ["old", "made-up", ""] {
            let (status, body) = send("POST", "cross-site", token, "application/json").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{token:?}");
            assert!(body.starts_with(r#"{"error":"#), "{body}");
        }
        assert_eq!(logged().await.len(), 1, "nothing recorded without a good session");
        assert_eq!(reached.load(Ordering::SeqCst), 2, "no refused change reached the page");
    }
}
