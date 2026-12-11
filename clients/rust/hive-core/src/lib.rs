//! Core of the Hive client: the parts that are not the UI.
//!
//! Hive keeps every server's key in the `#fragment` of its invite link, which a
//! browser never sends to a server. From that 32-byte secret the client derives
//! an AES-GCM key and a set of opaque ids, and the backend only ever sees those
//! ids plus ciphertext.
//!
//! Module map:
//! - [`config`]  backend coordinates (URL + public anon key)
//! - [`model`]   the row envelope as it exists in the database
//! - [`rest`]    PostgREST access: read a room, insert a row
//!
//! Deliberately not here yet: key derivation and sealing, which land once
//! `docs/map/crypto.md` pins the exact HKDF parameters. Guessing those would
//! produce a client that silently derives different keys, so the interface is
//! left out rather than stubbed with a plausible-looking wrong value.

pub mod account;
pub mod account_store;
pub mod actions;
pub mod canon;
pub mod chankeys;
pub mod config;
pub mod crypto;
pub mod error;
pub mod event;
pub mod files;
pub mod format;
pub mod identity;
pub mod identity_store;
pub mod invite;
pub mod journal;
pub mod keys;
pub mod layer;
pub mod moderation;
pub mod live;
pub mod model;
pub mod protect;
pub mod realtime;
pub mod rest;
pub mod roles;
pub mod session;
pub mod settings;

pub use error::{Error, Result};
