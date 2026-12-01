//! A user's SSH public keys, for SSSD. Anyone may read them; only an admin may
//! add or remove one, because whoever can write a user's keys can sign in as
//! that user on every Linux server that takes its keys from the directory.

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Form,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use super::ldap_mgmt::get_server;
use crate::{auth::CurrentUser, db, fsmo::Partitions, ldap, sshkey, AppState};

fn answer(value: serde_json::Value) -> Response {
    axum::Json(value).into_response()
}

fn failed(text: impl Into<String>) -> Response {
    answer(json!({ "error": text.into() }))
}

/// Whether each server's schema has the attribute, for greying the tab when a
/// panel opens. Short, so that a schema just extended shows within a minute;
/// the tab itself always asks the DC afresh.
const READY_KEPT: Duration = Duration::from_secs(60);
type Kept = HashMap<(i64, String), (Instant, bool)>;
static READY: Mutex<Option<Kept>> = Mutex::new(None);

const NOT_READY: &str = "The domain's schema has no SSH key attribute yet. Follow the steps on the SSH keys tab first.";

async fn user_dn(conn: &mut ldap3::Ldap, base_dn: &str, username: &str) -> Result<String, String> {
    ldap::account_dn(conn, base_dn, username).await?.ok_or_else(|| format!("There is no user named {username}."))
}

/// What the tab shows: the keys, or that the schema has to be extended first.
pub async fn list(State(state): State<AppState>, Path((id, username)): Path<(i64, String)>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return failed("This server is no longer in EasyDC");
    };
    let shown: Result<serde_json::Value, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let schema = Partitions::read(&mut conn, &base_dn).await.schema;
        let (attribute, class) = sshkey::present(&mut conn, &schema).await?;
        if !(attribute && class) {
            return Ok(json!({
                "ready": false,
                // Either half can be there alone, if a schema change stopped half way.
                "has_attribute": attribute,
                "has_class": class,
                "ldif": {
                    "attribute": format!("/servers/{id}/ssh-keys/schema/attribute.ldif"),
                    "class": format!("/servers/{id}/ssh-keys/schema/class.ldif"),
                },
                "dcs": format!("/servers/{id}/dcs"),
            }));
        }
        let dn = user_dn(&mut conn, &base_dn, &username).await?;
        Ok(json!({ "ready": true, "keys": sshkey::list(&mut conn, &dn).await?, "max": sshkey::MAX_KEYS }))
    }
    .await;
    match shown {
        Ok(value) => answer(value),
        Err(e) => failed(e),
    }
}

/// Only whether the schema is ready: the panel greys its SSH keys tab until it is.
pub async fn status(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return failed("This server is no longer in EasyDC");
    };
    let key = (id, server.ldap_url.clone());
    let kept = READY.lock().ok().and_then(|r| r.as_ref()?.get(&key).filter(|(at, _)| at.elapsed() < READY_KEPT).map(|(_, ready)| *ready));
    if let Some(ready) = kept {
        return answer(json!({ "ready": ready }));
    }
    let asked: Result<bool, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let schema = Partitions::read(&mut conn, &base_dn).await.schema;
        sshkey::ready(&mut conn, &schema).await
    }
    .await;
    match asked {
        Ok(ready) => {
            if let Ok(mut r) = READY.lock() {
                r.get_or_insert_with(Default::default).insert(key, (Instant::now(), ready));
            }
            answer(json!({ "ready": ready }))
        }
        Err(e) => failed(e),
    }
}

#[derive(Deserialize)]
pub struct AddForm {
    key: String,
}

pub async fn add(
    State(state): State<AppState>,
    CurrentUser(actor): CurrentUser,
    Path((id, username)): Path<(i64, String)>,
    Form(form): Form<AddForm>,
) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return failed("This server is no longer in EasyDC");
    };
    let result: Result<sshkey::Key, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let schema = Partitions::read(&mut conn, &base_dn).await.schema;
        if !sshkey::ready(&mut conn, &schema).await? {
            return Err(NOT_READY.to_string());
        }
        let dn = user_dn(&mut conn, &base_dn, &username).await?;
        sshkey::add(&mut conn, &dn, &username, &form.key).await
    }
    .await;
    // The fingerprint says which key without keeping it; what was pasted is not logged.
    let target = match &result {
        Ok(key) => format!("{username} ({})", key.fingerprint),
        Err(_) => username.clone(),
    };
    let logged = result.as_ref().map(|_| ()).map_err(Clone::clone);
    db::log_action(&state.db, &actor, "user.ssh_key_add", &target, Some(id), &logged).await;
    match result {
        Ok(key) => answer(json!({ "ok": true, "key": key })),
        Err(e) => failed(e),
    }
}

#[derive(Deserialize)]
pub struct RemoveForm {
    fingerprint: String,
}

pub async fn remove(
    State(state): State<AppState>,
    CurrentUser(actor): CurrentUser,
    Path((id, username)): Path<(i64, String)>,
    Form(form): Form<RemoveForm>,
) -> Response {
    let Some(server) = get_server(&state, id).await else {
        return failed("This server is no longer in EasyDC");
    };
    let result: Result<sshkey::Key, String> = async {
        let (mut conn, base_dn) = ldap::open(&server).await?;
        let dn = user_dn(&mut conn, &base_dn, &username).await?;
        sshkey::remove(&mut conn, &dn, &username, form.fingerprint.trim()).await
    }
    .await;
    let target = match &result {
        Ok(key) => format!("{username} ({})", key.fingerprint),
        Err(_) => username.clone(),
    };
    let logged = result.as_ref().map(|_| ()).map_err(Clone::clone);
    db::log_action(&state.db, &actor, "user.ssh_key_remove", &target, Some(id), &logged).await;
    match result {
        Ok(_) => answer(json!({ "ok": true })),
        Err(e) => failed(e),
    }
}

/// One of the two schema files, with this forest's schema DN in it, for the DC
/// that holds the schema master.
pub async fn schema_ldif(State(state): State<AppState>, Path((id, file)): Path<(i64, String)>) -> Response {
    let Some(part) = sshkey::Part::from_file(&file) else {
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
            sshkey::schema_ldif(part, &schema),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, format!("The schema file could not be made: {e}")).into_response(),
    }
}
