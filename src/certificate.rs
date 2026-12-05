//! A DC's certificate, read without checking it, for its dates: the health
//! check warns before it expires, and a refused connection says when the
//! dates are why.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::error::ErrorStack;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509Ref;

const DAY: i64 = 86_400;

/// When a certificate starts and stops being valid, in unix seconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Dates {
    pub not_before: i64,
    pub not_after: i64,
}

impl Dates {
    pub fn of(cert: &X509Ref) -> Result<Dates, ErrorStack> {
        Ok(Dates { not_before: unix(cert.not_before())?, not_after: unix(cert.not_after())? })
    }

    pub fn expired(&self, now: i64) -> bool {
        self.not_after < now
    }

    pub fn not_yet_valid(&self, now: i64) -> bool {
        self.not_before > now
    }

    /// Whole days until it expires; negative once it has.
    pub fn days_left(&self, now: i64) -> i64 {
        (self.not_after - now).div_euclid(DAY)
    }
}

fn unix(t: &Asn1TimeRef) -> Result<i64, ErrorStack> {
    let d = Asn1Time::from_unix(0)?.diff(t)?;
    Ok(i64::from(d.days) * DAY + i64::from(d.secs))
}

/// "2026-12-05 14:30 UTC".
pub fn when(unix: i64) -> String {
    let (y, m, d) = crate::health::civil_from_days(unix.div_euclid(DAY));
    let secs = unix.rem_euclid(DAY);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

/// The dates of the certificate `host` gives on `port`, which must speak TLS
/// from the start (LDAPS). The certificate is not checked: reading it is the
/// point. Also returns the address that answered. Blocking.
pub fn read(host: &str, port: u16, wait: Duration) -> Result<(Dates, SocketAddr), String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {host}"))?;
    let stream = TcpStream::connect_timeout(&addr, wait).map_err(|e| format!("port {port} unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(wait));
    let _ = stream.set_write_timeout(Some(wait));

    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::NONE);
    let config = builder.build().configure().map_err(|e| e.to_string())?;
    let tls = config.connect(host, stream).map_err(|e| format!("TLS handshake failed: {e}"))?;
    let cert = tls.ssl().peer_certificate().ok_or_else(|| "the server gave no certificate".to_string())?;
    Ok((Dates::of(&cert).map_err(|e| e.to_string())?, addr))
}

/// Why `host`'s certificate is refused, when its dates are the reason.
pub fn date_problem(host: &str, dates: &Dates, now: i64) -> Option<String> {
    if dates.expired(now) {
        Some(format!(
            "Connection failed: the certificate of {host} expired on {}, so this machine refuses it. \
             Give the DC a new certificate. If Samba made its own, it is in /var/lib/samba/private/tls/ on \
             the DC: move key.pem, cert.pem and ca.pem out of that folder and restart Samba, and it makes \
             new ones. Then install the new ca.pem here, as you did the old one. If the certificate came \
             from your own CA, issue a new one there. Until then, Skip TLS verification on this server (the \
             Edit button on its card on the Servers page) lets EasyDC connect, but the DC's identity is not \
             checked.",
            when(dates.not_after)
        ))
    } else if dates.not_yet_valid(now) {
        Some(format!(
            "Connection failed: the certificate of {host} is not valid until {}, so this machine refuses it. \
             A clock is probably wrong, on this machine or on the DC: check both, for example with timedatectl.",
            when(dates.not_before)
        ))
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::{X509, X509NameBuilder};
    use std::net::TcpListener;

    /// A self-signed certificate for `name`, valid between the two times.
    pub(crate) fn certificate(name: &str, not_before: i64, not_after: i64) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
        let subject = subject.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&subject).unwrap();
        b.set_issuer_name(&subject).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(Asn1Time::from_unix(not_before).unwrap().as_ref()).unwrap();
        b.set_not_after(Asn1Time::from_unix(not_after).unwrap().as_ref()).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }

    /// A TLS server on 127.0.0.1 that gives this certificate to everyone who
    /// connects, for as long as the test runs. Returns its port.
    pub(crate) fn tls_server(cert: X509, key: PKey<Private>) -> u16 {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                // The client may refuse the certificate: that is what is tested.
                if let Ok(mut tls) = acceptor.accept(stream) {
                    let _ = tls.shutdown();
                }
            }
        });
        port
    }

    #[test]
    fn dates_are_read_from_the_server() {
        let now = crate::db::unix_now();
        let (cert, key) = certificate("dc.test", now - 400 * DAY, now - 3 * DAY);
        let port = tls_server(cert, key);
        let (dates, addr) = read("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        assert_eq!(addr.port(), port);
        assert!(dates.expired(now));
        assert_eq!(dates.days_left(now), -3);
        let text = date_problem("dc.test", &dates, now).unwrap();
        assert!(text.contains("the certificate of dc.test expired on "), "{text}");
        assert!(text.contains("/var/lib/samba/private/tls/"), "{text}");
    }

    #[test]
    fn only_the_dates_are_judged() {
        let now = 1_800_000_000;
        let valid = Dates { not_before: now - DAY, not_after: now + 10 * DAY };
        assert_eq!(date_problem("dc", &valid, now), None);
        assert_eq!(valid.days_left(now), 10);

        let early = Dates { not_before: now + 2 * DAY, not_after: now + 400 * DAY };
        let text = date_problem("dc", &early, now).unwrap();
        assert!(text.contains("is not valid until 2027-01-17 08:00 UTC"), "{text}");
        assert!(text.contains("clock"), "{text}");

        // Hours from expiry is not expired, nor a whole day left.
        let today = Dates { not_before: now - DAY, not_after: now + 3600 };
        assert!(!today.expired(now));
        assert_eq!(today.days_left(now), 0);
    }

    #[test]
    fn times_are_written_in_utc() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(1_800_000_000), "2027-01-15 08:00 UTC");
    }
}
