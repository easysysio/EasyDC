//! SSH public keys on a user, for SSSD.
//!
//! SSSD reads a user's keys from an attribute on the user, `sshPublicKey`, and
//! `sshd` asks SSSD for them through `sss_ssh_authorizedkeys`. Samba's schema
//! has neither the attribute nor the class that lets a user hold it
//! (`ldapPublicKey`), so both are added once, on the schema master.
//!
//! The value kept is the key as one line, `ssh-ed25519 AAAA… comment`. SSSD
//! takes that, and also the bare binary key, which it tells by its first bytes.
//! Keys found stored in that second form are listed and removable too.

use ldap3::{Mod, Scope, SearchEntry};
use openssl::{base64, sha::sha256};
use serde::Serialize;
use std::collections::HashSet;

use crate::{
    health::{attrs_ci, read_one, search},
    ldap::{self, ldap_err, LdapResult, OP_TIMEOUT},
};

const ATTR: &str = "sshPublicKey";
const CLASS: &str = "ldapPublicKey";
/// A key line is far shorter than this; an RSA 8192 key is about 1,600 characters.
const MAX_LINE: usize = 4096;
const MAX_COMMENT: usize = 100;
/// Enough for every device a person signs in from, few enough to review.
pub const MAX_KEYS: usize = 20;

/// The schema comes in two files, applied one after the other, each in a run
/// of its own: the class names the attribute, which Samba only finds once the
/// attribute is in the schema. One file with both is refused ("Unable to find
/// attribute sshPublicKey in the schema").
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Part {
    Attribute,
    Class,
}

impl Part {
    /// By the name the page links to.
    pub fn from_file(name: &str) -> Option<Part> {
        match name {
            "attribute.ldif" => Some(Part::Attribute),
            "class.ldif" => Some(Part::Class),
            _ => None,
        }
    }

    pub fn file_name(self) -> &'static str {
        match self {
            Part::Attribute => "easydc-ssh-keys-1-attribute.ldif",
            Part::Class => "easydc-ssh-keys-2-class.ldif",
        }
    }
}

/// One of the schema files, with the schema's own DN to be put in.
pub fn schema_ldif(part: Part, schema_dn: &str) -> String {
    let file = match part {
        Part::Attribute => include_str!("sshkey-attribute.ldif"),
        Part::Class => include_str!("sshkey-class.ldif"),
    };
    file.replace("${SCHEMADN}", schema_dn)
}

/// One key on a user, as the page shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Key {
    /// `ssh-ed25519`; empty for a stored value that is not a key.
    pub kind: String,
    /// `ED25519`, `RSA 4096`, `ECDSA P-256`.
    pub label: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    pub comment: String,
    /// Why this key should not be trusted or cannot be used.
    pub problem: Option<String>,
}

/// A key read from text, with the line to store.
#[derive(Debug)]
struct Parsed {
    key: Key,
    line: String,
}

/// A value found on the user, and its bytes exactly as stored, which are what
/// removing it has to name.
struct Stored {
    key: Key,
    raw: Vec<u8>,
}

fn hint() -> String {
    "That does not look like an OpenSSH public key. It is one line, like ssh-ed25519 AAAA… name@host: the contents of the .pub file.".to_string()
}

fn damaged() -> String {
    "The key is cut short or damaged. Copy the whole line of the .pub file.".to_string()
}

/// The strings of an SSH key blob (RFC 4251): a length, then that many bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn string(&mut self) -> Option<&'a [u8]> {
        let length = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let rest = &self.0[4..];
        let value = rest.get(..length)?;
        self.0 = &rest[length..];
        Some(value)
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn bit_length(number: &[u8]) -> usize {
    match number.iter().position(|b| *b != 0) {
        Some(i) => (number.len() - i) * 8 - number[i].leading_zeros() as usize,
        None => 0,
    }
}

/// What a key blob is: its algorithm, what to call it, and what is wrong with
/// it. An error for a blob that is not a key of a kind OpenSSH still takes.
fn read_blob(blob: &[u8]) -> Result<(String, String, Option<String>), String> {
    let mut r = Reader(blob);
    let algo = std::str::from_utf8(r.string().ok_or_else(damaged)?).map_err(|_| damaged())?.to_string();
    let point = |r: &mut Reader, curve: &str, length: usize| -> Result<(), String> {
        if r.string() != Some(curve.as_bytes()) {
            return Err(damaged());
        }
        r.string().filter(|p| p.len() == length && p[0] == 4).map(|_| ()).ok_or_else(damaged)
    };
    let (label, problem) = match algo.as_str() {
        "ssh-ed25519" => {
            r.string().filter(|k| k.len() == 32).ok_or_else(damaged)?;
            ("ED25519".to_string(), None)
        }
        "ssh-rsa" => {
            let e = r.string().ok_or_else(damaged)?;
            let n = r.string().ok_or_else(damaged)?;
            if e.iter().all(|b| *b == 0) {
                return Err(damaged());
            }
            let bits = bit_length(n);
            let problem = (bits < 2048).then(|| format!("A {bits}-bit RSA key is too weak to trust. Use at least 2048 bits, or better an ed25519 key."));
            (format!("RSA {bits}"), problem)
        }
        "ecdsa-sha2-nistp256" => {
            point(&mut r, "nistp256", 65)?;
            ("ECDSA P-256".to_string(), None)
        }
        "ecdsa-sha2-nistp384" => {
            point(&mut r, "nistp384", 97)?;
            ("ECDSA P-384".to_string(), None)
        }
        "ecdsa-sha2-nistp521" => {
            point(&mut r, "nistp521", 133)?;
            ("ECDSA P-521".to_string(), None)
        }
        "sk-ssh-ed25519@openssh.com" => {
            r.string().filter(|k| k.len() == 32).ok_or_else(damaged)?;
            r.string().ok_or_else(damaged)?;
            ("ED25519 security key".to_string(), None)
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            point(&mut r, "nistp256", 65)?;
            r.string().ok_or_else(damaged)?;
            ("ECDSA P-256 security key".to_string(), None)
        }
        "ssh-dss" => return Err("DSA keys are no longer accepted by current OpenSSH. Make an ed25519 key instead.".to_string()),
        other => return Err(format!("{} is not a type of key EasyDC accepts.", other.chars().take(40).collect::<String>())),
    };
    if !r.done() {
        return Err(damaged());
    }
    Ok((algo, label, problem))
}

fn fingerprint(bytes: &[u8]) -> String {
    format!("SHA256:{}", base64::encode_block(&sha256(bytes)).trim_end_matches('='))
}

/// A key from one line of text. Whether it is weak is in `problem`, not an
/// error, so that a weak key already stored can still be listed.
fn parse_line(text: &str) -> Result<Parsed, String> {
    let text = text.trim();
    if text.contains("PRIVATE KEY") {
        return Err("That is a private key. Never put one here: give EasyDC the public half, the .pub file.".to_string());
    }
    if text.is_empty() {
        return Err("Paste the public key: the one line in the .pub file.".to_string());
    }
    if text.contains('\n') || text.contains('\r') {
        return Err("Add one key at a time: one line, as in the .pub file.".to_string());
    }
    if text.len() > MAX_LINE {
        return Err("That is too long to be a key.".to_string());
    }
    if text.chars().any(char::is_control) {
        return Err(hint());
    }
    let (kind, rest) = text.split_once(char::is_whitespace).ok_or_else(hint)?;
    if kind.contains(['=', ',', '"']) {
        return Err("Options in front of a key, such as command= or from=, are not supported: SSSD does not pass them to sshd.".to_string());
    }
    let rest = rest.trim_start();
    let (encoded, comment) = match rest.split_once(char::is_whitespace) {
        Some((encoded, comment)) => (encoded, comment.trim()),
        None => (rest, ""),
    };
    if encoded.is_empty() || !encoded.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) {
        return Err(hint());
    }
    let blob = base64::decode_block(encoded).map_err(|_| hint())?;
    if base64::encode_block(&blob) != encoded {
        return Err(hint());
    }
    let (algo, label, problem) = read_blob(&blob)?;
    if algo != kind {
        return Err(format!("The key says it is {} but it is {}. Copy the whole line of the .pub file.", kind.chars().take(40).collect::<String>(), algo));
    }
    let comment: String = comment.chars().take(MAX_COMMENT).collect();
    let line = if comment.is_empty() { format!("{kind} {encoded}") } else { format!("{kind} {encoded} {comment}") };
    Ok(Parsed { key: Key { kind: algo, label, fingerprint: fingerprint(&blob), comment, problem }, line })
}

/// A new key to put on a user: a good one, or why not.
fn accept(text: &str) -> Result<Parsed, String> {
    let parsed = parse_line(text)?;
    match &parsed.key.problem {
        Some(why) => Err(why.clone()),
        None => Ok(parsed),
    }
}

/// A value found on a user. Whatever it is, it is listed, so that it can be removed.
fn stored(raw: Vec<u8>) -> Stored {
    // The bare binary form starts with three null bytes (RFC 4253, 6.6).
    let text = if raw.len() > 4 && raw.starts_with(&[0, 0, 0]) {
        read_blob(&raw).ok().map(|(algo, ..)| format!("{algo} {}", base64::encode_block(&raw)))
    } else {
        String::from_utf8(raw.clone()).ok()
    };
    let parsed = text.map(|t| parse_line(&t));
    let key = match parsed {
        Some(Ok(p)) => p.key,
        other => Key {
            kind: String::new(),
            label: "Not a usable key".to_string(),
            fingerprint: fingerprint(&raw),
            comment: String::new(),
            problem: Some(match other {
                Some(Err(why)) => why,
                _ => "SSSD cannot read this value as a key.".to_string(),
            }),
        },
    };
    Stored { key, raw }
}

// ── the directory ────────────────────────────────────────────────────────────

/// Which of the two the schema has: (the attribute, the class). One without
/// the other is what a schema change stopped half way leaves.
pub async fn present(conn: &mut ldap3::Ldap, schema_dn: &str) -> LdapResult<(bool, bool)> {
    let attribute = format!("(&(objectClass=attributeSchema)(lDAPDisplayName={ATTR}))");
    let class = format!("(&(objectClass=classSchema)(lDAPDisplayName={CLASS}))");
    let attribute = !search(conn, schema_dn, Scope::OneLevel, &attribute, vec!["1.1"]).await?.is_empty();
    let class = !search(conn, schema_dn, Scope::OneLevel, &class, vec!["1.1"]).await?.is_empty();
    Ok((attribute, class))
}

/// Whether the schema has both, so that keys can be kept.
pub async fn ready(conn: &mut ldap3::Ldap, schema_dn: &str) -> LdapResult<bool> {
    let (attribute, class) = present(conn, schema_dn).await?;
    Ok(attribute && class)
}

fn values(entry: &SearchEntry) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = attrs_ci(entry, ATTR).into_iter().map(String::into_bytes).collect();
    all.extend(entry.bin_attrs.iter().filter(|(k, _)| k.eq_ignore_ascii_case(ATTR)).flat_map(|(_, v)| v.clone()));
    all
}

/// The classes of the user, and the keys on it.
async fn read(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<(Vec<String>, Vec<Stored>)> {
    let entry = read_one(conn, dn, vec!["objectClass", ATTR]).await?;
    Ok((attrs_ci(&entry, "objectClass"), values(&entry).into_iter().map(stored).collect()))
}

pub async fn list(conn: &mut ldap3::Ldap, dn: &str) -> LdapResult<Vec<Key>> {
    let mut keys: Vec<Key> = read(conn, dn).await?.1.into_iter().map(|s| s.key).collect();
    keys.sort_by(|a, b| a.comment.to_lowercase().cmp(&b.comment.to_lowercase()).then_with(|| a.fingerprint.cmp(&b.fingerprint)));
    Ok(keys)
}

/// Put a key on a user. `who` is the account's name, for the words.
pub async fn add(conn: &mut ldap3::Ldap, dn: &str, who: &str, text: &str) -> LdapResult<Key> {
    let parsed = accept(text)?;
    let (classes, keys) = read(conn, dn).await?;
    if keys.iter().any(|s| s.key.fingerprint == parsed.key.fingerprint) {
        return Err(format!("{who} already has that key."));
    }
    if keys.len() >= MAX_KEYS {
        return Err(format!("{who} already has {MAX_KEYS} keys, the most EasyDC keeps on one account. Remove one that is no longer used first."));
    }
    // Samba takes the class and the attribute in two changes, not one.
    if !classes.iter().any(|c| c.eq_ignore_ascii_case(CLASS)) {
        let class = vec![Mod::Add(b"objectClass".to_vec(), HashSet::from([CLASS.as_bytes().to_vec()]))];
        let res = conn.with_timeout(OP_TIMEOUT).modify(dn, class).await.map_err(ldap_err)?;
        if res.rc != 0 && res.rc != 20 {
            return Err(ldap::refused("Could not prepare the account for SSH keys", who, &res));
        }
    }
    let key = vec![Mod::Add(ATTR.as_bytes().to_vec(), HashSet::from([parsed.line.into_bytes()]))];
    let res = conn.with_timeout(OP_TIMEOUT).modify(dn, key).await.map_err(ldap_err)?;
    match res.rc {
        0 => Ok(parsed.key),
        20 => Err(format!("{who} already has that key.")),
        _ => Err(ldap::refused("Could not add the SSH key", who, &res)),
    }
}

/// Take a key off a user, by its fingerprint.
pub async fn remove(conn: &mut ldap3::Ldap, dn: &str, who: &str, fingerprint: &str) -> LdapResult<Key> {
    let (_, keys) = read(conn, dn).await?;
    let Some(found) = keys.into_iter().find(|s| s.key.fingerprint == fingerprint) else {
        return Err(format!("{who} no longer has that key. Reload the page to see the current list."));
    };
    let gone = vec![Mod::Delete(ATTR.as_bytes().to_vec(), HashSet::from([found.raw]))];
    let res = conn.with_timeout(OP_TIMEOUT).modify(dn, gone).await.map_err(ldap_err)?;
    match res.rc {
        0 => Ok(found.key),
        _ => Err(ldap::refused("Could not remove the SSH key", who, &res)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMx3cztxfZws3D2qZY7NAdACIlIRrp/xEpV5/jPuT9Eb ann@laptop";
    const ED_FP: &str = "SHA256:5AdxH+LrTUpIyvuqNamQatpunUJwmVaQCpiQjTR0zFo";
    const RSA2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDcrX+k/NLeYOdo6Pila5TTwGErlqgGpyb/kWA/3jxSfcLeaC5c9bYKhesVyEEvOh7KU5VneLwWFEnYzLSGk0r7+Cvr4A4a743BdLB44MMyCZxcebbGWwlAs1t0lj8qB1tp6exdffQ8RbxKQNIw52BGw4fp3BQiOYZ91pZb+5qPnGokeRS4fq+lENvDexKNKhF4Hyis+8/ArNx2N2GfiwoWluyXGG4ZPUqd7piv3EnpiV81zlf53rEf8aYESxkAINJlnc0LKtFz9zs7nmYktlp4hMA9Smaxg31eQQP/zQWiR2nFuUousRqSL8WCKLOpGEAHzQ2uTlV7zVFCLuBNUWVj";
    const RSA2048_FP: &str = "SHA256:38mmSw3GaR6W6VbWxfGDXmoN3Hx0I0LYNh5/dt5hDQg";
    const RSA3072: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDD2FAEkibuuTWqAA09Mq7gLGKDVIu+dF368K+Ui3cxlZug3S5oix/vPLX1afKkk5jQWJiOkWqrGNBU9b88aflmA71r3BRZAlvHtlhsrUO64vO9yvO9B8KiihqptxQALeeB8qEkKyopMwCcpjGyoNzrrWZD8O3Xv2G9wgv8MEtSpZ8sUJbJsMqKNW+m9D5inrxqMsGG1wyfqzLExaHtPUvtKXCYO6LBCobkPzcVQOziEY1OW66qPaVA5i6M4QYZHWVD3GqZsC1rtrdv0YXtw3JRGy/BqW4lBL3Q89qePD40a1eKBnnfbFd8fcXzHPOXB8yp7GgGn2s6W6gWvDevvcmZxOu7OrG4y/GnjuQXLOPbVWnJ9bf9kN/yagOuDXXvi7hOz4AD81NFecbBdtTms/x7wds2JLj4ofz7IO7t3d6r9p/ZRK37Jm58BbZkraXMTBFXAI+H1ejx3RXU8NqzUM/JCpmBVXPMQlbCjqLPMxNnxIwpQ6qPMPKtKBiGg0S3PKU= ann@rsa";
    const RSA3072_FP: &str = "SHA256:6ke8vm7KfFE7Kms8KSuB+9+JO0Iat1Ixl957M5B3X54";
    const RSA1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDVhkNZlPsEinlJXtgiMzBEea29uonouv4wa/t7WsPRBdTLMXthWlwmrwmMD1Cjs2CfVPDxi1EHQP8S20hIXQ0VMH4mse33+1X4mIXPrwZpHMn1q7lVVSoCJJNZDcVEUbpKOBU2vM7Ufw+BecCmXBe42inWXCv6jO7gtlXGF67QSQ== old";
    const RSA1024_FP: &str = "SHA256:1rNKcjqgFhXI2KvMg924iYbjikOHpffk+/3O09tjZQ0";
    const EC256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBA1v5r84pW6ciKj3bP5QA2NB0v1LWlCqA7TeAY9n7Lp8eRJHSf/ydX06cQhtxd7agk6FJ6GMCjV132xEmXbcblU= ann@ec";
    const EC256_FP: &str = "SHA256:MFhPhrsGC/Koe3wuUkzxsMjDRkzjhA7Gdf5hBBMyToU";
    const EC384: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBMxH6CnxIBzZwk5OogwP+8xXhodL/I0Ce+MrYv3gvUZ4tknbxsbWIjvUb5lkowtIPgoUhMA3vEOxEsp/7IBaRjn+ZJqwKHP/nV3j302Xwt1rYRvtz8GHPd0D/HKu2hn5mA== ann@ec384";
    const EC384_FP: &str = "SHA256:elD2dA2B0FalecJ8eK1+67JqgeXuJPDQEl2W3D0FfaI";
    const EC521: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFlwHSxJJKG0f0inZWhQfhEUc3ZEhdUncUf99Uy3v+e10RQzWVE+O4o8JM0Y1S44FY7G5QdSLYHGxF8VH8ojz9VCwD+2dVTWj+4l/2+EmV0jPWHJ6gQ6CCeBtck32JlwZpQy/XbrPvhP8flmMlmMqLbFga6E+BeKSbJZqDYlmBOKZycLg== ann@ec521";
    const EC521_FP: &str = "SHA256:17N0yY+ZhZaNrTd1B44q4va33SW+TLv/C9K6x1oB7oQ";

    /// A key blob from its parts, as ssh writes them.
    fn blob(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in parts {
            out.extend((p.len() as u32).to_be_bytes());
            out.extend(*p);
        }
        out
    }

    fn line(kind: &str, blob: &[u8]) -> String {
        format!("{kind} {}", base64::encode_block(blob))
    }

    #[test]
    fn real_keys_read_as_ssh_keygen_does() {
        for (text, fp, label, comment) in [
            (ED, ED_FP, "ED25519", "ann@laptop"),
            (RSA2048, RSA2048_FP, "RSA 2048", ""),
            (RSA3072, RSA3072_FP, "RSA 3072", "ann@rsa"),
            (EC256, EC256_FP, "ECDSA P-256", "ann@ec"),
            (EC384, EC384_FP, "ECDSA P-384", "ann@ec384"),
            (EC521, EC521_FP, "ECDSA P-521", "ann@ec521"),
        ] {
            let p = accept(text).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!((p.key.fingerprint.as_str(), p.key.label.as_str(), p.key.comment.as_str()), (fp, label, comment), "{label}");
            assert_eq!(p.line, text, "stored as the .pub file has it");
            assert_eq!(p.key.problem, None);
        }
    }

    #[test]
    fn the_stored_line_is_tidied() {
        let spaced = ED.replacen(' ', "   ", 1).replace("ann@laptop", "  ann@laptop  my old laptop  ");
        let p = accept(&format!("  {spaced}\n")).unwrap();
        assert_eq!(p.line, format!("{} ann@laptop  my old laptop", ED.rsplit_once(' ').unwrap().0));
        let long = format!("{} {}", ED, "x".repeat(300));
        assert_eq!(accept(&long).unwrap().key.comment.len(), MAX_COMMENT);
    }

    #[test]
    fn a_weak_rsa_key_is_refused_but_still_listed() {
        let why = accept(RSA1024).unwrap_err();
        assert!(why.contains("1024-bit") && why.contains("2048"), "{why}");
        let s = stored(RSA1024.as_bytes().to_vec());
        assert_eq!(s.key.label, "RSA 1024");
        assert!(s.key.problem.is_some());
        assert_eq!(s.key.fingerprint, RSA1024_FP, "so it can be removed");
    }

    #[test]
    fn security_keys_are_accepted() {
        let app = b"ssh:";
        let sk = line("sk-ssh-ed25519@openssh.com", &blob(&[b"sk-ssh-ed25519@openssh.com", &[7; 32], app]));
        assert_eq!(accept(&sk).unwrap().key.label, "ED25519 security key");
        let mut point = vec![4];
        point.extend([1; 64]);
        let sk = line("sk-ecdsa-sha2-nistp256@openssh.com", &blob(&[b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", &point, app]));
        assert_eq!(accept(&sk).unwrap().key.label, "ECDSA P-256 security key");
    }

    #[test]
    fn what_is_not_a_key_is_refused_in_words() {
        let private = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assert!(accept(private).unwrap_err().contains("private key"));
        assert!(accept("").unwrap_err().contains("Paste"));
        assert!(accept(&format!("{ED}\n{EC256}")).unwrap_err().contains("one key at a time"));
        assert!(accept("ssh-ed25519").is_err());
        assert!(accept("hello world").is_err());
        assert!(accept("ssh-ed25519 not*base64 x").is_err());
        assert!(accept(&format!("command=\"/bin/true\" {ED}")).unwrap_err().contains("Options"));
        assert!(accept(&format!("from=\"10.0.0.1\",no-pty {ED}")).unwrap_err().contains("Options"));
        assert!(accept("---- BEGIN SSH2 PUBLIC KEY ----").is_err());
        assert!(accept(&format!("{ED}\u{7}")).is_err(), "control characters");
        assert!(accept(&"a".repeat(MAX_LINE + 1)).is_err());
    }

    #[test]
    fn a_key_that_says_one_thing_and_is_another_is_refused() {
        let swapped = ED.replacen("ssh-ed25519", "ssh-rsa", 1);
        assert!(accept(&swapped).unwrap_err().contains("says it is ssh-rsa but it is ssh-ed25519"));
        let dsa = line("ssh-dss", &blob(&[b"ssh-dss", &[1; 20], &[2; 20], &[3; 20], &[4; 20]]));
        assert!(accept(&dsa).unwrap_err().contains("DSA"));
        let odd = line("ssh-nothing", &blob(&[b"ssh-nothing", &[1; 8]]));
        assert!(accept(&odd).unwrap_err().contains("not a type of key"));
    }

    #[test]
    fn a_cut_or_padded_key_is_refused() {
        let cut = &ED[..ED.find(" ann").unwrap() - 8];
        assert!(accept(cut).is_err(), "cut short");
        let b = base64::decode_block(ED.split(' ').nth(1).unwrap()).unwrap();
        let mut longer = b.clone();
        longer.extend([0, 0, 0, 1, 9]);
        assert!(accept(&line("ssh-ed25519", &longer)).unwrap_err().contains("damaged"), "extra data after the key");
        assert!(accept(&line("ssh-ed25519", &b[..b.len() - 1])).is_err());
        let wrong_size = line("ssh-ed25519", &blob(&[b"ssh-ed25519", &[1; 31]]));
        assert!(accept(&wrong_size).is_err());
        let wrong_curve = line("ecdsa-sha2-nistp256", &blob(&[b"ecdsa-sha2-nistp256", b"nistp384", &[4; 65]]));
        assert!(accept(&wrong_curve).is_err());
        // The padding is part of what was checked, not trimmed.
        assert!(accept(&ED.replacen("AAAAIMx3", "AAAAIMx3=", 1)).is_err());
    }

    #[test]
    fn a_stored_value_is_listed_whatever_it_is() {
        let text = stored(ED.as_bytes().to_vec());
        assert_eq!((text.key.fingerprint.as_str(), text.key.problem.clone()), (ED_FP, None));

        // The bare binary form, as SSSD also takes it: the same key, the same fingerprint.
        let binary = base64::decode_block(ED.split(' ').nth(1).unwrap()).unwrap();
        let s = stored(binary.clone());
        assert_eq!((s.key.fingerprint.as_str(), s.key.kind.as_str(), s.key.problem.clone()), (ED_FP, "ssh-ed25519", None));
        assert_eq!(s.raw, binary, "removed by the bytes it has");

        for junk in [b"nonsense".to_vec(), vec![0xff, 0xfe, 0x00, 0x01], b"ssh-rsa AAAA".to_vec(), vec![0, 0, 0, 9, 1, 2]] {
            let s = stored(junk.clone());
            assert_eq!(s.key.label, "Not a usable key");
            assert!(s.key.problem.is_some());
            assert_eq!(s.key.fingerprint, fingerprint(&junk), "still removable");
            assert_eq!(s.raw, junk);
        }
    }

    const SCHEMA: &str = "CN=Schema,CN=Configuration,DC=lab,DC=test";

    #[test]
    fn the_schema_comes_as_two_files_each_naming_the_domains_schema() {
        let attribute = schema_ldif(Part::Attribute, SCHEMA);
        let class = schema_ldif(Part::Class, SCHEMA);
        for ldif in [&attribute, &class] {
            assert!(!ldif.contains("${"), "every place filled");
            assert!(ldif.contains("changetype: add"));
            assert_eq!(ldif.matches("\ndn: ").count() + usize::from(ldif.starts_with("dn: ")), 1, "one entry in each file");
        }
        assert!(attribute.contains("dn: CN=sshPublicKey,CN=Schema,CN=Configuration,DC=lab,DC=test"));
        assert!(attribute.contains("objectCategory: CN=Attribute-Schema,CN=Schema,CN=Configuration,DC=lab,DC=test"));
        assert!(class.contains("dn: CN=ldapPublicKey,CN=Schema,CN=Configuration,DC=lab,DC=test"));
        assert!(class.contains("objectCategory: CN=Class-Schema,CN=Schema,CN=Configuration,DC=lab,DC=test"));
        // The class is what names the attribute, so it cannot go in the same run.
        assert!(class.contains("mayContain: sshPublicKey") && !attribute.contains("ldapPublicKey,"));
        // A may-contain, not a must-contain, so a user can have the class with no key.
        assert!(!class.contains("mustContain"));
    }

    #[test]
    fn the_files_are_asked_for_by_name() {
        assert_eq!(Part::from_file("attribute.ldif"), Some(Part::Attribute));
        assert_eq!(Part::from_file("class.ldif"), Some(Part::Class));
        assert_eq!(Part::from_file("../../etc/passwd"), None);
        assert_ne!(Part::Attribute.file_name(), Part::Class.file_name());
        assert!(Part::Attribute.file_name() < Part::Class.file_name(), "they sort in the order to apply them");
    }
}
