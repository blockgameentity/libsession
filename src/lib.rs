//! # libsession
//!
//! Rust bindings for [libsession-util](https://github.com/session-foundation/libsession-util),
//! the Session messenger client utility library.
//!
//! This crate provides safe, high-level Rust wrappers over the libsession-util C API
//! for account identity recovery and closed group management (v2 groups).
//!
//! ## Features
//!
//! - **Identity recovery** — Derive a full Session identity (ed25519 + x25519 keypairs,
//!   account ID) from a 13-word recovery mnemonic or a raw 16-byte seed.
//! - **Group administration** — Create groups, invite members, rekey, and manage
//!   subaccount authentication — matching the same protocol flow used by the official
//!   Session Android client.
//!
//! ## Quick start
//!
//! ### Recover an identity from a mnemonic
//!
//! ```no_run
//! use libsession::Identity;
//!
//! let identity = Identity::from_mnemonic(
//!     "your thirteen word recovery mnemonic phrase goes here trust abbey abbey abbey"
//! ).unwrap();
//!
//! println!("Account ID: {}", identity.account_id);
//! ```
//!
//! ### Create a group and invite a member
//!
//! ```no_run
//! use libsession::GroupAdmin;
//!
//! // Keys would normally come from Identity or be freshly generated.
//! # let user_secret = [0u8; 64];
//! # let group_pubkey = [0u8; 32];
//! # let group_secret = [0u8; 64];
//! let mut group = GroupAdmin::new(&user_secret, &group_pubkey, &group_secret).unwrap();
//!
//! group.set_name("My group").unwrap();
//! group.rekey().unwrap(); // required once after creation
//!
//! let result = group.invite(
//!     "0512345...",   // invitee's 66-char hex Session ID
//!     true,           // share_history — give access to past messages
//! ).unwrap();
//!
//! // result.key_supplement        — push to GROUP_KEYS namespace on the swarm
//! // result.rekey_message         — push to GROUP_KEYS namespace on the swarm
//! // result.member_auth_data      — send to the invitee in the invite message
//! // result.admin_signature       — send to the invitee in the invite message
//! ```

pub mod crypto;
pub mod events;
mod group_admin;
mod identity;
mod network;
pub mod proto;
mod user_groups;

#[allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code)]
pub(crate) mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use crypto::decrypt_incoming;
pub use events::{MessageEvent, Poller};
pub use group_admin::{GroupAdmin, InviteResult};
pub use identity::Identity;
pub use proto::extract_body;
pub use user_groups::{ClosedGroupInfo, CommunityInfo, LegacyGroupInfo, UserGroups};

use std::ffi::c_char;
use std::fmt;

// ── Errors ──────────────────────────────────────────────────────────────────

/// Errors returned by libsession operations.
#[derive(Debug, Clone)]
pub enum Error {
    /// The given string is not a valid 66-hex-character Session ID.
    InvalidSessionId(String),
    /// The recovery mnemonic could not be decoded.
    InvalidMnemonic(String),
    /// A libsession-util config object failed to initialise.
    InitFailed(String),
    /// Failed to write a member entry into the members config.
    MemberSetFailed,
    /// Failed to update a member's invite status.
    InviteFailed,
    /// Group rekey operation failed.
    RekeyFailed,
    /// Key supplement generation failed.
    KeySupplementFailed,
    /// Subaccount token / auth data generation failed.
    SubaccountFailed,
    /// Ed25519 signing operation failed.
    SigningFailed,
    /// Keypair derivation from seed failed.
    KeyDerivationFailed,
    /// The operation requires admin (group secret key) privileges.
    NotAdmin,
    /// A network request failed.
    NetworkError(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidSessionId(id) => write!(f, "invalid session ID: {id}"),
            Error::InvalidMnemonic(msg) => write!(f, "invalid mnemonic: {msg}"),
            Error::InitFailed(msg) => write!(f, "init failed: {msg}"),
            Error::MemberSetFailed => write!(f, "failed to set member"),
            Error::InviteFailed => write!(f, "failed to mark invite"),
            Error::RekeyFailed => write!(f, "rekey failed"),
            Error::KeySupplementFailed => write!(f, "key supplement failed"),
            Error::SubaccountFailed => write!(f, "subaccount creation failed"),
            Error::SigningFailed => write!(f, "ed25519 signing failed"),
            Error::KeyDerivationFailed => write!(f, "key derivation failed"),
            Error::NotAdmin => write!(f, "admin keys required for this operation"),
            Error::NetworkError(msg) => write!(f, "network error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

// ── Rekey message newtype ─────────────────────────────────────────────────

/// Binary rekey message to push to the `GROUP_KEYS` swarm namespace.
///
/// Wraps the raw bytes returned by a group rekey operation, providing type
/// safety so it cannot be accidentally confused with other byte buffers.
#[derive(Debug, Clone)]
pub struct RekeyMessage(Vec<u8>);

impl RekeyMessage {
    /// View the raw bytes of the rekey message.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume the wrapper and return the inner byte vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for RekeyMessage {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// ── Shared internal helpers ─────────────────────────────────────────────────

/// RAII wrapper for a libsession-util `config_object*`.
///
/// # Safety
///
/// The wrapped pointer is not `Send` or `Sync` — libsession-util config
/// objects must only be accessed from a single thread.
pub(crate) struct ConfigObject {
    pub ptr: *mut ffi::config_object,
}

impl fmt::Debug for ConfigObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigObject")
            .field("ptr", &self.ptr)
            .finish()
    }
}

impl Drop for ConfigObject {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::config_free(self.ptr) };
        }
    }
}

/// RAII wrapper for a libsession-util `config_group_keys*`.
///
/// # Safety
///
/// The wrapped pointer is not `Send` or `Sync` — libsession-util keys
/// objects must only be accessed from a single thread.
pub(crate) struct GroupKeysHandle {
    pub ptr: *mut ffi::config_group_keys,
}

impl fmt::Debug for GroupKeysHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupKeysHandle")
            .field("ptr", &self.ptr)
            .finish()
    }
}

impl Drop for GroupKeysHandle {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::groups_keys_free(self.ptr) };
        }
    }
}

/// Encode a byte slice as a lowercase hex string.
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a lowercase or uppercase hex string into bytes.
/// Returns `None` if the string has odd length or contains non-hex characters.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub(crate) fn error_buf_to_string(buf: &[u8; 256]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

pub(crate) fn c_char_array_to_string(buf: &[c_char]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..len].iter().map(|&b| b as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

unsafe extern "C" {
    #[link_name = "free"]
    pub(crate) fn libc_free(ptr: *mut std::ffi::c_void);
}
