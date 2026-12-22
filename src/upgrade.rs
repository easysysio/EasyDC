//! Bringing easydc.db up to date at startup, with a copy taken first.
//!
//! The database records which version of EasyDC's tables it holds, in SQLite's
//! `user_version`. When this version of EasyDC will change them, it first
//! copies the database into `db-backups/` next to it, and does not start if
//! that fails. A new, empty database needs no copy.
//!
//! Change [`SCHEMA_VERSION`] with every change to the tables: a test below
//! fails until it is.

use std::fs;
use std::path::{Path, PathBuf};

use sqlx::{sqlite::SqlitePool, AssertSqlSafe};

use crate::health::civil_from_days;

/// The version of EasyDC's tables. 1 is the tables of EasyDC 0.7.5; 2 adds
/// `server_dcs`, the domain's DCs for using another when one is down; 3 adds
/// self-service's tables (0.10.0).
pub const SCHEMA_VERSION: i64 = 3;

/// Where copies are kept, next to easydc.db.
pub const COPY_DIR: &str = "db-backups";

/// How many copies to keep. The oldest goes when a new one is made.
const KEEP: usize = 5;

/// What getting the database ready did.
#[derive(Debug, Default)]
pub struct Prepared {
    /// The copy made before the tables were changed.
    pub copy: Option<PathBuf>,
    /// The database was last used by a newer EasyDC.
    pub newer: bool,
}

/// Copy the database when this version will change it, then bring its tables
/// up to date. `dir` is the folder that holds easydc.db.
pub async fn prepare(pool: &SqlitePool, dir: &Path) -> Result<Prepared, String> {
    let read = |e: sqlx::Error| format!("EasyDC could not read easydc.db: {e}");
    let (tables,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
            .fetch_one(pool)
            .await
            .map_err(read)?;
    let (version,): (i64,) = sqlx::query_as("PRAGMA user_version").fetch_one(pool).await.map_err(read)?;

    let mut done = Prepared { newer: version > SCHEMA_VERSION, ..Default::default() };
    if tables > 0 && version < SCHEMA_VERSION {
        let copy = copy_database(pool, &dir.join(COPY_DIR), now()).await.map_err(|e| {
            format!(
                "EasyDC stopped, so that easydc.db is not changed without a copy. \
                 It could not copy it into {}: {e}",
                dir.join(COPY_DIR).display()
            )
        })?;
        done.copy = Some(copy);
    }

    crate::db::init_tables(pool).await.map_err(|e| match &done.copy {
        Some(copy) => format!("EasyDC could not update easydc.db: {e}. The copy from before is {}.", copy.display()),
        None => format!("EasyDC could not update easydc.db: {e}"),
    })?;

    if version < SCHEMA_VERSION {
        // A number, not text from outside: nothing to escape.
        sqlx::query(AssertSqlSafe(format!("PRAGMA user_version = {SCHEMA_VERSION}")))
            .execute(pool)
            .await
            .map_err(|e| format!("EasyDC could not record the version of easydc.db: {e}"))?;
    }
    Ok(done)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A file name that sorts by time: `easydc-20261203-101500-before-0.7.6.db`.
fn copy_name(ts: i64, n: u32) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    let s = ts.rem_euclid(86_400);
    let again = if n > 1 { format!("-{n}") } else { String::new() };
    format!(
        "easydc-{y:04}{m:02}{d:02}-{:02}{:02}{:02}{again}-before-{}.db",
        s / 3600,
        s % 3600 / 60,
        s % 60,
        env!("CARGO_PKG_VERSION")
    )
}

fn is_copy(name: &str) -> bool {
    name.starts_with("easydc-") && name.contains("-before-") && name.ends_with(".db")
}

/// Copy the whole database with SQLite, so the copy is consistent even if a
/// write was under way, into a file only EasyDC's account can read.
async fn copy_database(pool: &SqlitePool, dir: &Path, ts: i64) -> Result<PathBuf, String> {
    let folder = dir.to_path_buf();
    let path = tokio::task::spawn_blocking(move || new_copy_file(&folder, ts))
        .await
        .map_err(|e| e.to_string())??;

    let target = path.to_str().ok_or("the folder's name is not valid UTF-8")?.to_string();
    if let Err(e) = sqlx::query("VACUUM INTO ?").bind(&target).execute(pool).await {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e.to_string());
    }
    let folder = dir.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || remove_old_copies(&folder, KEEP)).await;
    Ok(path)
}

/// Make the private folder, and in it the empty private file the copy goes
/// into. Blocking, so it runs off the async threads.
fn new_copy_file(dir: &Path, ts: i64) -> Result<PathBuf, String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        // A folder made by hand may be open to others.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }

    // SQLite writes into an empty file that already exists, so make it private
    // first. A second start in the same second gets its own name.
    let mut n = 1;
    loop {
        let path = dir.join(copy_name(ts, n));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Keep the newest `keep` copies. Anything else in the folder is left alone.
/// A copy that cannot be removed stays: it is only disk space.
fn remove_old_copies(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_copy(n))
        .collect();
    names.sort();
    let old = names.len().saturating_sub(keep);
    for name in &names[..old] {
        let _ = fs::remove_file(dir.join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::str::FromStr;

    struct Scratch {
        dir: PathBuf,
        pool: SqlitePool,
    }

    impl Scratch {
        async fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("easydc-upgrade-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", dir.join("easydc.db").display()))
                .unwrap()
                .create_if_missing(true);
            let pool = SqlitePoolOptions::new().max_connections(2).connect_with(opts).await.unwrap();
            Scratch { dir, pool }
        }

        fn copies(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.dir.join(COPY_DIR))
                .map(|r| r.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
                .unwrap_or_default();
            names.sort();
            names
        }

        async fn version(&self) -> i64 {
            sqlx::query_as::<_, (i64,)>("PRAGMA user_version").fetch_one(&self.pool).await.unwrap().0
        }

        /// A database as EasyDC 0.7.5 left it: tables, an account, no version.
        async fn old(&self) {
            crate::db::init_tables(&self.pool).await.unwrap();
            sqlx::query("INSERT INTO users (username, password_hash, is_admin) VALUES ('admin', 'x', 1)")
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn a_new_database_needs_no_copy() {
        let s = Scratch::new().await;
        let done = prepare(&s.pool, &s.dir).await.unwrap();
        assert!(done.copy.is_none());
        assert!(!s.dir.join(COPY_DIR).exists());
        assert_eq!(s.version().await, SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn an_old_database_is_copied_first() {
        let s = Scratch::new().await;
        s.old().await;
        let done = prepare(&s.pool, &s.dir).await.unwrap();
        let copy = done.copy.expect("a copy");
        assert_eq!(s.copies().len(), 1);
        assert_eq!(s.version().await, SCHEMA_VERSION);

        // The copy is the database as it was: the account, and no version yet.
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", copy.display())).unwrap().read_only(true);
        let old = SqlitePool::connect_with(opts).await.unwrap();
        let (users,): (i64,) = sqlx::query_as("SELECT count(*) FROM users").fetch_one(&old).await.unwrap();
        let (version,): (i64,) = sqlx::query_as("PRAGMA user_version").fetch_one(&old).await.unwrap();
        assert_eq!((users, version), (1, 0));
    }

    #[tokio::test]
    async fn an_up_to_date_database_is_not_copied_again() {
        let s = Scratch::new().await;
        s.old().await;
        prepare(&s.pool, &s.dir).await.unwrap();
        let done = prepare(&s.pool, &s.dir).await.unwrap();
        assert!(done.copy.is_none());
        assert_eq!(s.copies().len(), 1);
    }

    #[tokio::test]
    async fn a_newer_database_is_not_marked_older() {
        let s = Scratch::new().await;
        s.old().await;
        sqlx::query(AssertSqlSafe(format!("PRAGMA user_version = {}", SCHEMA_VERSION + 1))).execute(&s.pool).await.unwrap();
        let done = prepare(&s.pool, &s.dir).await.unwrap();
        assert!(done.newer && done.copy.is_none());
        assert_eq!(s.version().await, SCHEMA_VERSION + 1);
    }

    #[tokio::test]
    async fn no_copy_means_no_change() {
        let s = Scratch::new().await;
        s.old().await;
        fs::write(s.dir.join(COPY_DIR), "a file where the folder should be").unwrap();
        let err = prepare(&s.pool, &s.dir).await.unwrap_err();
        assert!(err.contains("stopped"), "{err}");
        assert_eq!(s.version().await, 0, "the database is left as it was");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn copies_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new().await;
        s.old().await;
        // A folder someone made by hand, open to all.
        fs::create_dir(s.dir.join(COPY_DIR)).unwrap();
        fs::set_permissions(s.dir.join(COPY_DIR), fs::Permissions::from_mode(0o755)).unwrap();
        let copy = prepare(&s.pool, &s.dir).await.unwrap().copy.unwrap();
        assert_eq!(fs::metadata(s.dir.join(COPY_DIR)).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(copy).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn only_the_newest_copies_are_kept() {
        let s = Scratch::new().await;
        s.old().await;
        let dir = s.dir.join(COPY_DIR);
        for day in 0..7 {
            copy_database(&s.pool, &dir, 1_800_000_000 + day * 86_400).await.unwrap();
        }
        fs::write(dir.join("notes.txt"), "mine").unwrap();
        remove_old_copies(&dir, KEEP);
        let copies = s.copies();
        assert_eq!(copies.len(), KEEP + 1, "{copies:?}");
        assert!(copies.contains(&"notes.txt".to_string()), "other files stay");
        assert!(copies[0].starts_with("easydc-20270117-"), "the two oldest went: {copies:?}");
    }

    #[tokio::test]
    async fn two_copies_in_one_second_both_stay() {
        let s = Scratch::new().await;
        s.old().await;
        let dir = s.dir.join(COPY_DIR);
        let a = copy_database(&s.pool, &dir, 1_800_000_000).await.unwrap();
        let b = copy_database(&s.pool, &dir, 1_800_000_000).await.unwrap();
        assert_ne!(a, b);
        assert_eq!(s.copies().len(), 2);
    }

    #[test]
    fn copy_names_sort_by_time() {
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(copy_name(1_800_000_000, 1), format!("easydc-20270115-080000-before-{v}.db"));
        assert_eq!(copy_name(1_800_000_000, 2), format!("easydc-20270115-080000-2-before-{v}.db"));
        assert!(is_copy(&copy_name(0, 1)) && !is_copy("easydc.db") && !is_copy("notes.txt"));
    }

    /// The tables a new database gets. When this changes, raise
    /// SCHEMA_VERSION, then update this list.
    #[tokio::test]
    async fn the_schema_version_matches_the_tables() {
        let s = Scratch::new().await;
        crate::db::init_tables(&s.pool).await.unwrap();
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
                .fetch_all(&s.pool)
                .await
                .unwrap();
        let mut found = Vec::new();
        for (kind, name) in rows {
            if kind == "table" {
                let cols: Vec<(String,)> = sqlx::query_as("SELECT name FROM pragma_table_info(?)")
                    .bind(&name)
                    .fetch_all(&s.pool)
                    .await
                    .unwrap();
                let cols: Vec<String> = cols.into_iter().map(|c| c.0).collect();
                found.push(format!("{name}({})", cols.join(",")));
            } else {
                found.push(format!("{kind} {name}"));
            }
        }
        let tables = [
            "index audit_log_ts",
            "app_settings(key,value)",
            "audit_log(id,ts,actor,action,target,server_id,result,detail)",
            "health_hidden(server_id,check_id,fingerprint,reason,hidden_by,hidden_at)",
            "permissions(username,area,level)",
            "self_service(server_id,enabled,bind_dn,bind_password,ous,ssh_keys,changed_by,changed_at,ldap_url,skip_tls,admins)",
            "self_service_sessions(token_hash,server_id,guid,username,pwd_last_set,changed_here,created_at,last_seen)",
            "server_dcs(server_id,host,own)",
            "servers(id,name,ldap_url,bind_dn,bind_password,skip_tls)",
            "sessions(id,token,created_at,username,last_seen)",
            "sign_in_challenges(token,username,created_at)",
            "tls_certificate(id,cert_pem,key_pem,uploaded)",
            "user_recovery_codes(username,code_hash)",
            "user_totp(username,secret,enabled,created_at,last_step,failures,locked_until)",
            "users(id,username,password_hash,is_admin,kind,server_id,domain_user)",
        ];
        assert_eq!(
            (SCHEMA_VERSION, found.iter().map(String::as_str).collect::<Vec<_>>()),
            (3, tables.to_vec()),
            "the tables changed: raise SCHEMA_VERSION, then update this list"
        );
    }
}
