# Reference

## Architecture

```mermaid
graph LR
    A["Administrators · any browser"] -->|"HTTPS :3000"| B["EasyDC (Rust / Axum)"]
    U["Domain users · self-service"] -->|"HTTPS :4000"| B
    B -->|"LDAP / LDAPS"| C[("Samba AD DC")]
    B -->|"LDAP / LDAPS"| D[("Samba AD DC")]
    B --> E[("SQLite: logins · servers · audit log")]
```

EasyDC is a web application and an LDAP client in one binary. Each request opens an LDAP
connection to the chosen domain controller, binds as that server's bind account, and reads
or writes the directory directly. Nothing runs on the domain controllers themselves.

EasyDC waits up to **10 seconds** to connect to a DC and up to **30 seconds** for each
answer. A DC that does not answer in time gets a message on the page instead of a page that
never finishes loading. This happens when the DC is down, or busy with a long change such as
deleting an OU with thousands of objects: Samba finishes that before it makes any other
change. A change EasyDC sent may then still be made once the DC is free, so check again in a
few minutes; the audit log records it as failed, with the reason.

## Requirements

| Category | Supported |
|---|---|
| **Directory** | Samba Active Directory domain controller, reachable over LDAP (389) or LDAPS (636), and SMB (445) on the PDC emulator to create or delete GPOs |
| **Bind account** | Read/write access to the partitions you manage; Domain Admins for full use |
| **EasyDC host** | Linux x86_64 or arm64 — `.deb` and `.rpm` packages, a Docker image, or the bare binary |
| **Browser** | Any current browser |

## Files and ports

| | |
|---|---|
| **Web UI** | HTTPS on `0.0.0.0:3000`, or `--port` / `EASYDC_PORT`; plain HTTP is redirected. `EASYDC_TLS=off` serves plain HTTP |
| **Self-service** | HTTPS on `0.0.0.0:4000`, or `EASYDC_SELF_SERVICE_PORT`; `off` for none. Plain HTTP is refused. `EASYDC_TRUSTED_PROXIES` names reverse proxies whose `X-Forwarded-For` it believes. See [Self-service](self-service.md) |
| **Database** | `/var/lib/easydc/easydc.db` when installed from a package; `/data/easydc.db` in the Docker image; `easydc.db` in the working directory otherwise |
| **Outbound** | LDAP / LDAPS to each domain controller you add |

## Security notes

- **Bind passwords** for the servers you add are stored in the EasyDC database. Restrict
  the file to the service user. A stored password is never sent to a new address: changing a
  server's LDAP URL, or turning on Skip TLS verification, needs the password typed again.
- **Admin passwords** are stored as bcrypt hashes. Sessions use an `HttpOnly`,
  `SameSite=Strict` cookie, marked `Secure` when the proxy reports HTTPS.
- **Changes must come from EasyDC's own pages.** EasyDC checks the browser's `Sec-Fetch-Site`
  header or, without it, `Origin`, and refuses a change sent by another site. `SameSite=Strict`
  does not stop another port on the same host, or another name in the same domain. If
  someone's sign-in was used, it is in the audit log as `access.refused`. See also
  [reverse proxies](install.md#https).
- **Two-factor sign-in** for local accounts uses TOTP. Recovery codes are stored hashed.
  The authenticator secrets are in `easydc.db`, so protect its backups like the bind
  passwords.
- **Sessions end** after 8 hours without activity, and 24 hours after sign-in however
  active. Changing a password, or removing an administrator, drops that account's other
  sessions.
- The web UI is **HTTPS**, with a self-signed certificate until you add your own (see
  [HTTPS](install.md#https)). Session cookies are `Secure` and `HttpOnly`.
- **Password writes** require LDAPS; Samba refuses them over plain LDAP.

## Technology

| Component | Library |
|---|---|
| Web framework | [Axum](https://github.com/tokio-rs/axum) |
| Async runtime | [Tokio](https://tokio.rs/) |
| Database | SQLite via [sqlx](https://github.com/launchbadge/sqlx) |
| Templates | [Tera](https://keats.github.io/tera/), compiled into the binary |
| LDAP client | [ldap3](https://github.com/inejge/ldap3) |
| Password hashing | [bcrypt](https://crates.io/crates/bcrypt) |
| UI | Bootstrap 5 + Bootstrap Icons |
