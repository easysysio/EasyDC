//! Self-service for domain users: a site of its own, on its own port, where
//! people change their own password, phone numbers, office and SSH keys.
//!
//! It is part of EasyDC's program but shares nothing with EasyDC's pages:
//! not the port, the sign-in, the cookie or the sessions. It reaches the
//! domain with a limited account of its own, never with EasyDC's bind
//! account, so a mistake here cannot do what EasyDC's account can.

pub mod settings;
