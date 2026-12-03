//! Using another DC when the server's own DC does not answer.
//!
//! Each server is one LDAP URL. While its DC answers, EasyDC remembers the
//! domain's other writable DCs, as the directory names them, in its database.
//! When that DC cannot be reached at all, pages use one of the others, with
//! the same account, TLS setting and port, and say so. EasyDC goes back to the
//! server's own DC as soon as it answers again.
//!
//! Only the directory's own list is used, never DNS or anything typed
//! elsewhere, so the bind password goes nowhere the domain does not name.
//! The list is forgotten when the server's address changes.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use sqlx::sqlite::SqlitePool;

/// How long a DC that did not answer is passed over before it is tried again.
pub const DOWN_FOR: Duration = Duration::from_secs(60);

/// How often the list of DCs is read again while the server's DC answers.
const REFRESH: Duration = Duration::from_secs(600);

static DB: OnceLock<SqlitePool> = OnceLock::new();

/// What EasyDC knows about each server's DCs, by server id.
static STATE: LazyLock<Mutex<HashMap<i64, State>>> = LazyLock::new(Default::default);

#[derive(Default, Clone)]
struct State {
    /// The list has been read from the database.
    loaded: bool,
    /// The server's own DC, by the name it gives itself.
    own: Option<String>,
    /// The domain's other writable DCs.
    others: Vec<String>,
    refreshed: Option<Instant>,
    /// When the server's own DC last could not be reached, and why.
    down: Option<(Instant, String)>,
    /// The DC in use instead, while the server's own does not answer.
    using: Option<String>,
}

/// Where EasyDC keeps the lists. Without it (in tests), they are kept in
/// memory only.
pub fn init(pool: SqlitePool) {
    let _ = DB.set(pool);
}

/// Another DC in use instead of the server's own.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fallback {
    /// The DC that is not answering, as the server's LDAP URL names it.
    pub down: String,
    /// The DC in use instead.
    pub using: String,
    /// Why the server's own DC could not be used.
    pub reason: String,
}

impl Fallback {
    pub fn message(&self) -> String {
        format!("{} is not answering, so EasyDC is using {}.", self.down, self.using)
    }

    /// What the banner says after the message.
    pub fn advice(&self) -> &'static str {
        "Changes are made there, and reach the other DCs as they replicate. EasyDC tries the server's own DC again every minute."
    }

    /// The banner's text, for the page or for a page that asks afterwards.
    pub fn view(&self) -> serde_json::Value {
        serde_json::json!({ "message": self.message(), "advice": self.advice(), "reason": self.reason })
    }
}

/// Marks each answer on a server's pages while another of its DCs is in use,
/// so a page that loads its data afterwards can show the banner too: it was
/// drawn before EasyDC knew the server's DC was down.
pub async fn mark_response(request: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let id = server_in_path(request.uri().path());
    let mut response = next.run(request).await;
    if let Some(id) = id
        && using(id).is_some()
    {
        response.headers_mut().insert("x-easydc-fallback", axum::http::HeaderValue::from_static("1"));
    }
    response
}

/// The server id in "/servers/<id>/...".
fn server_in_path(path: &str) -> Option<i64> {
    path.strip_prefix("/servers/")?.split('/').next()?.parse().ok()
}

fn with<R>(server_id: i64, f: impl FnOnce(&mut State) -> R) -> R {
    let mut map = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(map.entry(server_id).or_default())
}

/// The DC in use instead of the server's own, if any. `down` is the name in
/// the server's LDAP URL.
pub fn status(server_id: i64, down: &str) -> Option<Fallback> {
    with(server_id, |s| {
        let using = s.using.clone()?;
        let reason = s.down.as_ref().map(|(_, r)| r.clone()).unwrap_or_default();
        Some(Fallback { down: down.to_string(), using, reason })
    })
}

/// The DC in use instead of the server's own, by server id alone, for the
/// audit log: "on dc2, because dc1 did not answer".
pub fn using(server_id: i64) -> Option<String> {
    with(server_id, |s| s.using.clone())
}

/// The server's own DC did not answer within the last minute.
pub fn down_recently(server_id: i64) -> bool {
    with(server_id, |s| s.down.as_ref().is_some_and(|(at, _)| at.elapsed() < DOWN_FOR))
}

/// Why the server's own DC was last passed over, while it still is.
pub fn down_reason(server_id: i64) -> Option<String> {
    with(server_id, |s| s.down.as_ref().filter(|(at, _)| at.elapsed() < DOWN_FOR).map(|(_, r)| r.clone()))
}

/// The server's own DC did not answer when last tried, however long ago.
pub fn was_down(server_id: i64) -> bool {
    with(server_id, |s| s.down.is_some())
}

pub fn mark_down(server_id: i64, reason: &str) {
    with(server_id, |s| s.down = Some((Instant::now(), reason.to_string())));
}

pub fn mark_using(server_id: i64, host: &str) {
    with(server_id, |s| s.using = Some(host.to_string()));
}

/// No other DC could be used either.
pub fn mark_none(server_id: i64) {
    with(server_id, |s| s.using = None);
}

/// The server's own DC answered: stop using another.
pub fn mark_up(server_id: i64) {
    with(server_id, |s| {
        s.down = None;
        s.using = None;
    });
}

/// The DCs to try when the server's own does not answer: the one that
/// worked last time first, then the others by name.
pub async fn candidates(server_id: i64) -> Vec<String> {
    load(server_id).await;
    with(server_id, |s| {
        let mut hosts = s.others.clone();
        hosts.sort_by_key(|h| h.to_lowercase());
        if let Some(last) = &s.using
            && let Some(at) = hosts.iter().position(|h| h.eq_ignore_ascii_case(last))
        {
            let h = hosts.remove(at);
            hosts.insert(0, h);
        }
        hosts
    })
}

/// The list should be read again from the directory.
pub fn needs_refresh(server_id: i64) -> bool {
    with(server_id, |s| s.refreshed.is_none_or(|at| at.elapsed() >= REFRESH))
}

/// Keep what the server's own DC says: its own name and the domain's
/// writable DCs. Saved only when it changed.
pub async fn remember(server_id: i64, own: &str, dcs: &[String]) {
    load(server_id).await;
    let mut others: Vec<String> = dcs
        .iter()
        .map(|d| d.trim().trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case(own))
        .collect();
    others.sort_by_key(|h| h.to_lowercase());
    others.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    let changed = with(server_id, |s| {
        s.refreshed = Some(Instant::now());
        let changed = s.own.as_deref() != Some(own) || s.others != others;
        s.own = Some(own.to_string());
        s.others = others.clone();
        changed
    });
    if changed && let Some(db) = DB.get() {
        let _ = save(db, server_id, own, &others).await;
    }
}

/// Forget a server's DCs, when its address changes or it is removed: the new
/// address may be another domain, whose DCs must not get its password.
pub async fn forget(db: &SqlitePool, server_id: i64) {
    with(server_id, |s| *s = State { loaded: true, ..Default::default() });
    let _ = sqlx::query("DELETE FROM server_dcs WHERE server_id = ?").bind(server_id).execute(db).await;
}

/// Read the saved list once, so it is there after a restart even when the
/// server's DC is down.
async fn load(server_id: i64) {
    if with(server_id, |s| s.loaded) {
        return;
    }
    let rows: Vec<(String, bool)> = match DB.get() {
        Some(db) => sqlx::query_as("SELECT host, own FROM server_dcs WHERE server_id = ? ORDER BY host")
            .bind(server_id)
            .fetch_all(db)
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    with(server_id, |s| {
        if s.loaded {
            return;
        }
        s.loaded = true;
        for (host, own) in rows {
            if own {
                s.own = Some(host);
            } else {
                s.others.push(host);
            }
        }
    });
}

async fn save(db: &SqlitePool, server_id: i64, own: &str, others: &[String]) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM server_dcs WHERE server_id = ?").bind(server_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO server_dcs (server_id, host, own) VALUES (?, ?, 1)")
        .bind(server_id)
        .bind(own)
        .execute(&mut *tx)
        .await?;
    for host in others {
        sqlx::query("INSERT INTO server_dcs (server_id, host, own) VALUES (?, ?, 0)")
            .bind(server_id)
            .bind(host)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test uses its own server id: the state is shared.

    #[tokio::test]
    async fn the_servers_own_dc_is_not_a_fallback() {
        remember(9101, "dc1.lab.test", &["DC1.lab.test.".into(), "dc3.lab.test".into(), "dc2.lab.test".into(), "".into()]).await;
        assert_eq!(candidates(9101).await, ["dc2.lab.test", "dc3.lab.test"]);
        assert!(!needs_refresh(9101));
    }

    #[tokio::test]
    async fn the_dc_that_worked_last_is_tried_first() {
        remember(9102, "dc1.lab.test", &["dc2.lab.test".into(), "dc3.lab.test".into()]).await;
        mark_down(9102, "refused");
        mark_using(9102, "dc3.lab.test");
        assert_eq!(candidates(9102).await, ["dc3.lab.test", "dc2.lab.test"]);
    }

    #[tokio::test]
    async fn a_dc_that_answers_again_is_used_again() {
        mark_down(9103, "Connection failed: dc1 turned the connection away");
        mark_using(9103, "dc2.lab.test");
        assert!(down_recently(9103) && was_down(9103));
        assert!(down_reason(9103).unwrap().contains("turned the connection away"));
        let f = status(9103, "dc1.lab.test").unwrap();
        assert_eq!(f.message(), "dc1.lab.test is not answering, so EasyDC is using dc2.lab.test.");
        assert!(f.reason.contains("turned the connection away"));
        assert_eq!(using(9103).as_deref(), Some("dc2.lab.test"));

        mark_up(9103);
        assert!(!down_recently(9103) && !was_down(9103));
        assert_eq!(down_reason(9103), None);
        assert_eq!(status(9103, "dc1.lab.test"), None);
        assert_eq!(using(9103), None);
    }

    async fn scratch_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("easydc-failover-{}.db", uuid::Uuid::new_v4()));
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(&path).create_if_missing(true);
        let db = SqlitePool::connect_with(opts).await.unwrap();
        crate::db::init_tables(&db).await.unwrap();
        (db, path)
    }

    async fn rows(db: &SqlitePool, server_id: i64) -> Vec<(String, bool)> {
        sqlx::query_as("SELECT host, own FROM server_dcs WHERE server_id = ? ORDER BY host")
            .bind(server_id)
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_changed_address_forgets_the_dcs() {
        let (db, path) = scratch_db().await;
        save(&db, 9104, "dc1.lab.test", &["dc2.lab.test".into()]).await.unwrap();
        remember(9104, "dc1.lab.test", &["dc2.lab.test".into()]).await;
        mark_down(9104, "x");
        mark_using(9104, "dc2.lab.test");
        forget(&db, 9104).await;
        assert!(candidates(9104).await.is_empty());
        assert_eq!(using(9104), None);
        assert!(needs_refresh(9104));
        assert!(rows(&db, 9104).await.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn only_a_servers_pages_are_marked() {
        assert_eq!(server_in_path("/servers/2/users"), Some(2));
        assert_eq!(server_in_path("/servers/12"), Some(12));
        assert_eq!(server_in_path("/servers/new"), None);
        assert_eq!(server_in_path("/settings"), None);
    }

    #[tokio::test]
    async fn the_list_is_saved_and_read_back() {
        let (db, path) = scratch_db().await;
        save(&db, 5, "dc1.lab.test", &["dc2.lab.test".into(), "dc3.lab.test".into()]).await.unwrap();
        save(&db, 5, "dc1.lab.test", &["dc2.lab.test".into()]).await.unwrap();
        assert_eq!(rows(&db, 5).await, [("dc1.lab.test".to_string(), true), ("dc2.lab.test".to_string(), false)]);
        let _ = std::fs::remove_file(path);
    }
}
