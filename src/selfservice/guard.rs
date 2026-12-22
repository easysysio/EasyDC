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
//! - **One try at a time for an account.** Tries for one account wait their
//!   turn, and each reads the DC's count again once it has it, so many sent
//!   at once cannot all pass the check and lock the account together.
//! - **Its own count, per account**, not per name typed (`ann`, `LAB\ann` and
//!   `ann@lab.test` are one account), in case the DC in use changes. Old
//!   passwords typed in a change count too.
//! - **A count per address**, so one machine cannot work through every name.
//!   Tries still waiting for the DC's answer count towards it too.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// With no lockout limit on the domain, this many wrong passwords in
/// [`DEFAULT_WINDOW`] pause an account's sign-ins here.
const DEFAULT_ALLOWED: i64 = 5;
const DEFAULT_WINDOW: i64 = 15 * 60;
/// From one address, this many wrong passwords in [`ADDRESS_WINDOW`], for any accounts.
const ADDRESS_ALLOWED: i64 = 30;
const ADDRESS_WINDOW: i64 = 15 * 60;
/// How far EasyDC's clock may be from the DC's. Times the DC wrote are
/// trusted to have passed only this much later.
pub const CLOCK_MARGIN: i64 = 5 * 60;
/// Past this many keys, new names nobody has (and new addresses) share one
/// count each, so that guessing cannot fill the memory.
const KEPT: usize = 20_000;
/// Keys whose window has passed are dropped at most this often.
const PRUNE_EVERY: i64 = 60;

/// An account's lockout rules, as the policy that applies to it sets them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lockout {
    /// Wrong passwords that lock the account; 0 is never.
    pub threshold: i64,
    /// Seconds after which the count starts again.
    pub window: i64,
}

impl Lockout {
    /// No lockout limit: what a domain without one, or a policy that cannot
    /// be read, is counted with.
    pub const NONE: Lockout = Lockout { threshold: 0, window: 0 };

    /// How many wrong passwords the site may let through in a window: one
    /// fewer than lock the account. None when any wrong one would lock it.
    pub fn allowed(self) -> Option<i64> {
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
    // The window has passed only once it has on the DC's clock too.
    let window = rules.window() + CLOCK_MARGIN;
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
    window: i64,
}

/// Wrong passwords counted here, by key: an account's GUID, a name nobody
/// has, or an address; and the tries still running from each address.
#[derive(Default)]
pub struct Counts {
    counts: HashMap<String, Count>,
    running: HashMap<String, i64>,
    pruned: i64,
}

impl Counts {
    /// Seconds this key must wait, if it must.
    pub fn wait(&self, key: &str, now: i64) -> Option<i64> {
        self.counts.get(key).filter(|c| c.until > now).map(|c| c.until - now)
    }

    fn prune(&mut self, now: i64) {
        if now - self.pruned < PRUNE_EVERY {
            return;
        }
        self.pruned = now;
        self.counts.retain(|_, c| c.until > now || now - c.first < c.window);
    }

    /// The key counted under: past [`KEPT`] keys, a new name nobody has or
    /// a new address shares one count with the others of its kind.
    fn kept<'a>(&self, key: &'a str) -> &'a str {
        if self.counts.len() < KEPT || self.counts.contains_key(key) {
            return key;
        }
        match key.as_bytes().first() {
            Some(b'?') => "?",
            Some(b'@') => "@",
            _ => key,
        }
    }

    /// One more wrong password for `key`, allowed `allowed` in `window` seconds.
    fn failed(&mut self, key: &str, allowed: i64, window: i64, now: i64) {
        self.prune(now);
        let key = self.kept(key).to_string();
        let c = self.counts.entry(key).or_insert_with(|| Count { first: now, window, ..Count::default() });
        if now - c.first >= window {
            *c = Count { first: now, window, ..Count::default() };
        }
        c.n += 1;
        if c.n >= allowed {
            c.until = c.first + window;
        }
    }

    /// Start a try from the address with key `key`, unless its wrong
    /// passwords and the tries still running reach its limit: then the
    /// seconds to wait. Ok has the key it is counted under, for [`Counts::finish`].
    fn start(&mut self, key: &str, now: i64) -> Result<String, i64> {
        let key = self.kept(key).to_string();
        let key = key.as_str();
        if let Some(w) = self.wait(key, now) {
            return Err(w);
        }
        let wrong = self.counts.get(key).filter(|c| now - c.first < c.window).map_or(0, |c| c.n);
        let running = self.running.get(key).copied().unwrap_or(0);
        if wrong + running >= ADDRESS_ALLOWED {
            return Err(60);
        }
        *self.running.entry(key.to_string()).or_default() += 1;
        Ok(key.to_string())
    }

    fn finish(&mut self, key: &str) {
        if let Some(n) = self.running.get_mut(key) {
            *n -= 1;
            if *n <= 0 {
                self.running.remove(key);
            }
        }
    }

    pub fn forget(&mut self, key: &str) {
        self.counts.remove(key);
    }
}

pub static COUNTS: LazyLock<Mutex<Counts>> = LazyLock::new(Default::default);

pub fn account_key(server_id: i64, guid: &str) -> String {
    format!("{server_id}:{guid}")
}

/// No longer than a name can be: what is typed is not kept whole.
pub fn name_key(typed: &str) -> String {
    let name: String = typed.trim().chars().take(260).collect();
    format!("?{}", name.to_lowercase())
}

pub fn address_key(ip: &str) -> String {
    format!("@{ip}")
}

/// Seconds to wait before any of these keys may try again, if any must.
pub fn wait(keys: &[&str], now: i64) -> Option<i64> {
    let counts = COUNTS.lock().ok()?;
    keys.iter().filter_map(|k| counts.wait(k, now)).max()
}

/// A wrong password for an account with these rules, or (with None) for
/// something that cannot be anyone's name, from this address.
pub fn failed(key: &str, rules: Option<Lockout>, address: &str, now: i64) {
    let Ok(mut counts) = COUNTS.lock() else { return };
    let rules = rules.unwrap_or(Lockout::NONE);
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

type Turns = HashMap<String, Arc<tokio::sync::Mutex<()>>>;
static TURNS: LazyLock<Mutex<Turns>> = LazyLock::new(Default::default);

/// An account's turn to try a password, from an address. Hold it until the
/// answer is counted; dropping it lets the next try for the account go.
pub struct Turn {
    key: String,
    address: String,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Wait for the account's turn, then start a try from this address: Err
/// with the seconds to wait if the account or the address must.
pub async fn take_turn(key: &str, address: &str) -> Result<Turn, i64> {
    let lock = match TURNS.lock() {
        Ok(mut turns) => turns.entry(key.to_string()).or_default().clone(),
        Err(_) => return Err(60),
    };
    let held = lock.lock_owned().await;
    let now = crate::db::unix_now();
    let Ok(mut counts) = COUNTS.lock() else { return Err(60) };
    if let Some(w) = counts.wait(key, now) {
        return Err(w);
    }
    let address = counts.start(&address_key(address), now)?;
    Ok(Turn { key: key.to_string(), address, held: Some(held) })
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Ok(mut counts) = COUNTS.lock() {
            counts.finish(&self.address);
        }
        drop(self.held.take());
        // Nobody else holds or waits for it: the map need not keep it.
        if let Ok(mut turns) = TURNS.lock()
            && turns.get(&self.key).is_some_and(|l| Arc::strong_count(l) == 1)
        {
            turns.remove(&self.key);
        }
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
        let window = 30 * 60 + CLOCK_MARGIN;
        assert_eq!(dc_wait(THREE, 0, 0, now), None);
        assert_eq!(dc_wait(THREE, 1, now - 10, now), None, "a second wrong password still leaves one");
        assert_eq!(dc_wait(THREE, 2, now - 10, now), Some(window - 10), "the last one is the person's");
        assert_eq!(dc_wait(THREE, 2, now - 30 * 60, now), Some(CLOCK_MARGIN), "the DC's clock may be behind");
        assert_eq!(dc_wait(THREE, 2, now - window, now), None, "a count older than the window is 0");
        assert_eq!(dc_wait(Lockout::NONE, 50, now, now), None, "no lockout on the domain");
        let one = Lockout { threshold: 1, window: 600 };
        assert_eq!(one.allowed(), None, "a wrong password would lock it at once");
        assert_eq!(dc_wait(one, 0, 0, now), Some(60));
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
    fn tries_still_running_count_towards_the_address() {
        let mut c = Counts::default();
        let now = 9_000;
        for _ in 0..ADDRESS_ALLOWED - 1 {
            c.failed("@10.0.0.1", ADDRESS_ALLOWED, ADDRESS_WINDOW, now);
        }
        assert_eq!(c.start("@10.0.0.1", now), Ok("@10.0.0.1".to_string()));
        assert_eq!(c.start("@10.0.0.1", now), Err(60), "one more running would reach the limit");
        c.finish("@10.0.0.1");
        assert!(c.start("@10.0.0.1", now).is_ok());
        assert!(c.running.contains_key("@10.0.0.1"));
        c.finish("@10.0.0.1");
        assert!(c.running.is_empty());
    }

    #[test]
    fn guessing_cannot_fill_the_memory() {
        let mut c = Counts::default();
        let now = 1_000;
        for i in 0..KEPT + 50 {
            c.failed(&format!("?name{i}"), 5, 900, now);
        }
        assert!(c.counts.len() <= KEPT + 1, "{}", c.counts.len());
        assert!(c.counts.get("?").is_some_and(|x| x.n == 50), "new names share one count");
        c.failed("?late", 5, 900, now + 901);
        assert!(c.counts.len() < 10, "stale names are dropped");
        assert_eq!(name_key(&"a".repeat(2_000_000)).len(), 261);
    }

    #[tokio::test]
    async fn one_try_at_a_time_for_an_account() {
        let first = take_turn("7:turns", "192.0.2.7").await.ok().unwrap();
        let second = tokio::spawn(async { take_turn("7:turns", "192.0.2.8").await.is_ok() });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "the second waits for the first");
        drop(first);
        assert!(second.await.unwrap());
        assert!(!TURNS.lock().unwrap().contains_key("7:turns"), "nothing kept once both are done");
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
