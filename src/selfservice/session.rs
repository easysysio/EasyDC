//! Self-service's own sessions: a table, a cookie and limits of their own,
//! so a self-service sign-in can never open an EasyDC page, nor the other way
//! round. A session holds the account's GUID and never its password.

use axum::http::{header, HeaderMap, HeaderValue};
use sqlx::{Row, SqlitePool};

/// A session ends after this long without a request…
pub const IDLE: i64 = 15 * 60;
/// …and this long after sign-in, however busy.
pub const MAX_AGE: i64 = 60 * 60;
/// The cookie's name. Browsers send cookies to every port of a host, so it
/// must differ from EasyDC's `session`. `__Host-`: browsers take it only
/// over HTTPS, for this host alone, so another host in the domain cannot
/// set one here.
pub const COOKIE: &str = "__Host-easydc_self_service";

/// A session's pwdLastSet when it could not be read back after a change
/// made here: the next request takes the DC's.
pub const UNKNOWN_PWD_LAST_SET: i64 = -1;

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub server_id: i64,
    pub guid: String,
    pub username: String,
    /// The account's pwdLastSet at sign-in, or after a change made here.
    pub pwd_last_set: i64,
    /// Unix time of a password change made in this session; 0 if none.
    pub changed_here: i64,
    pub created_at: i64,
    pub last_seen: i64,
}

pub async fn init(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS self_service_sessions (
            token_hash   TEXT PRIMARY KEY,
            server_id    INTEGER NOT NULL,
            guid         TEXT NOT NULL,
            username     TEXT NOT NULL,
            pwd_last_set INTEGER NOT NULL,
            changed_here INTEGER NOT NULL DEFAULT 0,
            created_at   INTEGER NOT NULL,
            last_seen    INTEGER NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Only a hash is stored: a copy of the database opens no session.
fn hash(token: &str) -> String {
    openssl::sha::sha256(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn new_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    openssl::rand::rand_bytes(&mut b).map_err(|e| e.to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub fn expired(s: &Session, now: i64) -> bool {
    now - s.created_at >= MAX_AGE || now - s.last_seen >= IDLE
}

/// Start a session; returns its token, for the cookie.
pub async fn start(pool: &SqlitePool, s: &Session) -> Result<String, String> {
    let token = new_token()?;
    sqlx::query("DELETE FROM self_service_sessions WHERE created_at < ? OR last_seen < ?")
        .bind(s.created_at - MAX_AGE)
        .bind(s.created_at - IDLE)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO self_service_sessions (token_hash, server_id, guid, username, pwd_last_set, changed_here, created_at, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash(&token))
    .bind(s.server_id)
    .bind(&s.guid)
    .bind(&s.username)
    .bind(s.pwd_last_set)
    .bind(s.changed_here)
    .bind(s.created_at)
    .bind(s.last_seen)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(token)
}

pub async fn find(pool: &SqlitePool, token: &str) -> Option<Session> {
    let row = sqlx::query(
        "SELECT server_id, guid, username, pwd_last_set, changed_here, created_at, last_seen
         FROM self_service_sessions WHERE token_hash = ?",
    )
    .bind(hash(token))
    .fetch_optional(pool)
    .await
    .ok()??;
    Some(Session {
        server_id: row.get("server_id"),
        guid: row.get("guid"),
        username: row.get("username"),
        pwd_last_set: row.get("pwd_last_set"),
        changed_here: row.get("changed_here"),
        created_at: row.get("created_at"),
        last_seen: row.get("last_seen"),
    })
}

pub async fn touch(pool: &SqlitePool, token: &str, now: i64) {
    let _ = sqlx::query("UPDATE self_service_sessions SET last_seen = ? WHERE token_hash = ?")
        .bind(now)
        .bind(hash(token))
        .execute(pool)
        .await;
}

pub async fn end(pool: &SqlitePool, token: &str) {
    let _ = sqlx::query("DELETE FROM self_service_sessions WHERE token_hash = ?").bind(hash(token)).execute(pool).await;
}

/// After a password change here: this session goes on with the new
/// password, and every other session of the account ends.
pub async fn changed_password(pool: &SqlitePool, token: &str, s: &Session, pwd_last_set: i64, now: i64) {
    let _ = sqlx::query("DELETE FROM self_service_sessions WHERE server_id = ? AND guid = ? AND token_hash <> ?")
        .bind(s.server_id)
        .bind(&s.guid)
        .bind(hash(token))
        .execute(pool)
        .await;
    let _ = sqlx::query("UPDATE self_service_sessions SET pwd_last_set = ?, changed_here = ? WHERE token_hash = ?")
        .bind(pwd_last_set)
        .bind(now)
        .bind(hash(token))
        .execute(pool)
        .await;
}

/// The pwdLastSet a session had as [`UNKNOWN_PWD_LAST_SET`], read at last.
pub async fn learned_pwd_last_set(pool: &SqlitePool, token: &str, pwd_last_set: i64) {
    let _ = sqlx::query("UPDATE self_service_sessions SET pwd_last_set = ? WHERE token_hash = ? AND pwd_last_set = ?")
        .bind(pwd_last_set)
        .bind(hash(token))
        .bind(UNKNOWN_PWD_LAST_SET)
        .execute(pool)
        .await;
}

/// When the server is removed from EasyDC, or self-service turned off.
pub async fn end_all(pool: &SqlitePool, server_id: i64) {
    let _ = sqlx::query("DELETE FROM self_service_sessions WHERE server_id = ?").bind(server_id).execute(pool).await;
}

/// Every self-service token the browser sent. Usually one; more if another
/// page on this host set one too, so the caller tries each, rather than
/// whichever came first.
pub fn tokens(headers: &HeaderMap) -> Vec<String> {
    let prefix = format!("{COOKIE}=");
    let mut out: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|s| s.trim().strip_prefix(&prefix).map(String::from))
        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    out.dedup();
    out.truncate(4);
    out
}

/// The session of the first token that has one, and that token.
pub async fn find_any(pool: &SqlitePool, tokens: &[String]) -> Option<(String, Session)> {
    for t in tokens {
        if let Some(s) = find(pool, t).await {
            return Some((t.clone(), s));
        }
    }
    None
}

/// The cookie. Always Secure: self-service is only served over HTTPS.
pub fn cookie(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Secure"))
        .unwrap_or_else(|_| clear_cookie())
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_str(&format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0"))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        init(&pool).await.unwrap();
        pool
    }

    fn session(guid: &str, now: i64) -> Session {
        Session { server_id: 2, guid: guid.into(), username: "ann".into(), pwd_last_set: 7, changed_here: 0, created_at: now, last_seen: now }
    }

    #[tokio::test]
    async fn only_a_hash_of_the_token_is_kept() {
        let pool = pool().await;
        let token = start(&pool, &session("g1", 1000)).await.unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(find(&pool, &token).await, Some(session("g1", 1000)));
        let stored: String = sqlx::query_scalar("SELECT token_hash FROM self_service_sessions").fetch_one(&pool).await.unwrap();
        assert_ne!(stored, token);
        end(&pool, &token).await;
        assert_eq!(find(&pool, &token).await, None);
    }

    #[tokio::test]
    async fn a_change_ends_the_accounts_other_sessions() {
        let pool = pool().await;
        let mine = start(&pool, &session("g1", 1000)).await.unwrap();
        let other = start(&pool, &session("g1", 1000)).await.unwrap();
        let someone = start(&pool, &session("g2", 1000)).await.unwrap();
        changed_password(&pool, &mine, &session("g1", 1000), 99, 1100).await;
        let now = find(&pool, &mine).await.unwrap();
        assert_eq!((now.pwd_last_set, now.changed_here), (99, 1100));
        assert_eq!(find(&pool, &other).await, None);
        assert!(find(&pool, &someone).await.is_some());
        end_all(&pool, 2).await;
        assert_eq!(find(&pool, &someone).await, None);
    }

    #[test]
    fn sessions_are_short_and_the_cookie_is_its_own() {
        let s = session("g", 0);
        assert!(!expired(&s, IDLE - 1));
        assert!(expired(&s, IDLE));
        assert!(expired(&Session { last_seen: MAX_AGE, ..s }, MAX_AGE));
        let t = "a".repeat(64);
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("session=x; {COOKIE}={t}")).unwrap());
        assert_eq!(tokens(&h), vec![t.clone()]);
        h.insert(header::COOKIE, HeaderValue::from_static("session=aaaa"));
        assert!(tokens(&h).is_empty(), "EasyDC's own cookie is not self-service's");
        let c = cookie(&t);
        assert!(c.to_str().unwrap().starts_with("__Host-easydc_self_service="));
        assert!(c.to_str().unwrap().contains("Path=/; HttpOnly; SameSite=Strict; Secure") && !c.to_str().unwrap().contains("Domain"));
        assert!(clear_cookie().to_str().unwrap().starts_with("__Host-easydc_self_service=;"));
    }

    #[tokio::test]
    async fn a_second_cookie_does_not_hide_the_session() {
        let pool = pool().await;
        let mine = start(&pool, &session("g1", 1000)).await.unwrap();
        let planted = "b".repeat(64);
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("{COOKIE}={planted}; {COOKIE}={mine}")).unwrap());
        assert_eq!(tokens(&h).len(), 2);
        assert_eq!(find_any(&pool, &tokens(&h)).await.map(|(t, _)| t), Some(mine.clone()));
        let unknown = Session { pwd_last_set: UNKNOWN_PWD_LAST_SET, ..session("g1", 1000) };
        let t = start(&pool, &unknown).await.unwrap();
        learned_pwd_last_set(&pool, &t, 55).await;
        assert_eq!(find(&pool, &t).await.unwrap().pwd_last_set, 55);
        learned_pwd_last_set(&pool, &t, 66).await;
        assert_eq!(find(&pool, &t).await.unwrap().pwd_last_set, 55, "only once");
    }
}
