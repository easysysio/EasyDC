//! Keeping self-service from locking people out.
//!
//! Anyone who can open the site can type someone else's name and guess. Each
//! wrong password counts towards that account's lockout on the DC, so the
//! site would let a stranger lock the whole domain out, one name at a time.
//! So it stops first:
//!
//! - **The DC's own count.** Before trying a password, the site reads the
//!   account's `badPwdCount` on the same DC, and stops one short of the
//!   lockout limit of the policy that applies to the user. The last try is
//!   left to the person, at a computer in the domain.
//! - **Its own count, per account**, not per name typed (`ann`, `LAB\ann` and
//!   `ann@lab.test` are one account), in case the DC in use changes. Old
//!   passwords typed in a change count too.
//! - **A count per address**, so one machine cannot work through every name.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

/// With no lockout limit on the domain, this many wrong passwords in
/// [`DEFAULT_WINDOW`] pause an account's sign-ins here.
const DEFAULT_ALLOWED: i64 = 5;
const DEFAULT_WINDOW: i64 = 15 * 60;
/// From one address, this many wrong passwords in [`ADDRESS_WINDOW`], for any accounts.
const ADDRESS_ALLOWED: i64 = 30;
const ADDRESS_WINDOW: i64 = 15 * 60;
/// More keys than this and the stale ones are dropped.
const KEPT: usize = 20_000;

/// An account's lockout rules, as the policy that applies to it sets them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lockout {
    /// Wrong passwords that lock the account; 0 is never.
    pub threshold: i64,
    /// Seconds after which the count starts again.
    pub window: i64,
}

impl Lockout {
    /// How many wrong passwords the site may let through in a window: one
    /// fewer than lock the account. None when any wrong one would lock it.
    fn allowed(self) -> Option<i64> {
        match self.threshold {
            t if t <= 0 => Some(DEFAULT_ALLOWED),
            t => Some(t - 1).filter(|n| *n > 0),
        }
    }

    fn window(self) -> i64 {
        if self.threshold > 0 && self.window > 0 { self.window } else { DEFAULT_WINDOW }
    }
}

/// Seconds to wait before this account may try a password, from the DC's own
/// count: `bad` wrong passwords, the last at `last_bad` (Unix time). Samba
/// keeps the old count after the window, so a stale one is taken as 0.
pub fn dc_wait(rules: Lockout, bad: i64, last_bad: i64, now: i64) -> Option<i64> {
    if rules.threshold <= 0 {
        return None;
    }
    let window = rules.window();
    let counted = if now - last_bad >= window { 0 } else { bad };
    match rules.allowed() {
        Some(allowed) if counted < allowed => None,
        _ => Some((last_bad + window - now).max(60)),
    }
}

#[derive(Debug, Default, Clone)]
struct Count {
    n: i64,
    first: i64,
    until: i64,
}

/// Wrong passwords counted here, by key: an account's GUID, a name nobody
/// has, or an address.
#[derive(Default)]
pub struct Counts(HashMap<String, Count>);

impl Counts {
    /// Seconds this key must wait, if it must.
    pub fn wait(&self, key: &str, now: i64) -> Option<i64> {
        self.0.get(key).filter(|c| c.until > now).map(|c| c.until - now)
    }

    /// One more wrong password for `key`, allowed `allowed` in `window` seconds.
    fn failed(&mut self, key: &str, allowed: i64, window: i64, now: i64) {
        if self.0.len() >= KEPT {
            self.0.retain(|_, c| c.until > now || now - c.first < window.max(DEFAULT_WINDOW));
        }
        let c = self.0.entry(key.to_string()).or_insert_with(|| Count { first: now, ..Count::default() });
        if now - c.first >= window {
            *c = Count { first: now, ..Count::default() };
        }
        c.n += 1;
        if c.n >= allowed {
            c.until = c.first + window;
        }
    }

    pub fn forget(&mut self, key: &str) {
        self.0.remove(key);
    }
}

pub static COUNTS: LazyLock<Mutex<Counts>> = LazyLock::new(Default::default);

pub fn account_key(server_id: i64, guid: &str) -> String {
    format!("{server_id}:{guid}")
}

pub fn name_key(typed: &str) -> String {
    format!("?{}", typed.trim().to_lowercase())
}

pub fn address_key(ip: &str) -> String {
    format!("@{ip}")
}

/// Seconds to wait before any of these keys may try again, if any must.
pub fn wait(keys: &[&str], now: i64) -> Option<i64> {
    let counts = COUNTS.lock().ok()?;
    keys.iter().filter_map(|k| counts.wait(k, now)).max()
}

/// A wrong password for an account with these rules, or (with None) for a
/// name nobody has, from this address.
pub fn failed(key: &str, rules: Option<Lockout>, address: &str, now: i64) {
    let Ok(mut counts) = COUNTS.lock() else { return };
    let rules = rules.unwrap_or(Lockout { threshold: 0, window: 0 });
    // None: any wrong password would lock it, and the DC's count stops the next.
    let allowed = rules.allowed().unwrap_or(1);
    counts.failed(key, allowed, rules.window(), now);
    counts.failed(&address_key(address), ADDRESS_ALLOWED, ADDRESS_WINDOW, now);
}

/// The right password: the account's own count starts again. The address's does not.
pub fn succeeded(key: &str) {
    if let Ok(mut counts) = COUNTS.lock() {
        counts.forget(key);
    }
}

/// "about 3 minutes", for a wait.
pub fn minutes(secs: i64) -> String {
    match (secs + 59) / 60 {
        1 => "a minute".to_string(),
        m => format!("{m} minutes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THREE: Lockout = Lockout { threshold: 3, window: 30 * 60 };

    #[test]
    fn the_dc_count_stops_one_short_of_the_lockout() {
        let now = 1_000_000;
        assert_eq!(dc_wait(THREE, 0, 0, now), None);
        assert_eq!(dc_wait(THREE, 1, now - 10, now), None, "a second wrong password still leaves one");
        assert_eq!(dc_wait(THREE, 2, now - 10, now), Some(30 * 60 - 10), "the last one is the person's");
        assert_eq!(dc_wait(THREE, 2, now - 30 * 60, now), None, "a count older than the window is 0");
        assert_eq!(dc_wait(Lockout { threshold: 0, window: 0 }, 50, now, now), None, "no lockout on the domain");
        let one = Lockout { threshold: 1, window: 600 };
        assert_eq!(dc_wait(one, 0, 0, now), Some(60), "a wrong password would lock it at once");
    }

    #[test]
    fn the_own_count_pauses_an_account_and_an_address() {
        let mut c = Counts::default();
        let now = 5_000;
        c.failed("1:guid", 2, 600, now);
        assert_eq!(c.wait("1:guid", now), None);
        c.failed("1:guid", 2, 600, now + 5);
        assert_eq!(c.wait("1:guid", now + 5), Some(595));
        assert_eq!(c.wait("1:guid", now + 600), None, "the window has passed");
        c.failed("1:guid", 2, 600, now + 700);
        assert_eq!(c.wait("1:guid", now + 700), None, "and the count started again");
        c.forget("1:guid");
        assert_eq!(c.wait("1:guid", now + 701), None);
    }

    #[test]
    fn keys_for_one_account_are_the_same_whatever_was_typed() {
        assert_eq!(account_key(2, "abc"), "2:abc");
        assert_eq!(name_key(" LAB\\Nobody "), "?lab\\nobody");
        assert_ne!(address_key("10.0.0.1"), name_key("10.0.0.1"));
        assert_eq!(minutes(30), "a minute");
        assert_eq!(minutes(61), "2 minutes");
    }
}
