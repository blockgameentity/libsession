use std::ffi::CString;
use std::ptr;

use crate::identity::Identity;
use crate::network;
use crate::{c_char_array_to_string, error_buf_to_string, ffi, libc_free, ConfigObject, Error};

/// Information about a v2 closed group from the user's group list.
#[derive(Debug, Clone)]
pub struct ClosedGroupInfo {
    /// 66-hex-character group ID.
    pub id: String,
    /// Human-readable group name (may be empty).
    pub name: String,
    /// Whether the user has admin (secret key) access.
    pub have_secretkey: bool,
    /// The 64-byte admin secret key, if `have_secretkey` is true.
    pub secretkey: Option<[u8; 64]>,
    /// Pinned priority (0 = unpinned, negative = hidden, positive = pinned).
    pub priority: i32,
    /// Unix timestamp (seconds) when the user joined.
    pub joined_at: i64,
    /// Whether the group is in invite-but-not-accepted state.
    pub invited: bool,
    /// Removal status: 0 = not removed, 1 = kicked, 2 = group destroyed.
    pub removed_status: i32,
}

/// Information about a community (open group) from the user's group list.
#[derive(Debug, Clone)]
pub struct CommunityInfo {
    /// Normalized base URL of the community server.
    pub base_url: String,
    /// Room name (case-preserving).
    pub room: String,
    /// 32-byte server public key.
    pub pubkey: [u8; 32],
    /// Pinned priority.
    pub priority: i32,
    /// Unix timestamp (seconds) when joined.
    pub joined_at: i64,
    /// Whether in invite-but-not-accepted state.
    pub invited: bool,
}

/// Information about a legacy (v1) closed group from the user's group list.
#[derive(Debug, Clone)]
pub struct LegacyGroupInfo {
    /// 66-hex-character session ID of the legacy group.
    pub session_id: String,
    /// Human-readable group name.
    pub name: String,
    /// Pinned priority.
    pub priority: i32,
    /// Unix timestamp (seconds) when joined.
    pub joined_at: i64,
    /// Whether in invite-but-not-accepted state.
    pub invited: bool,
}

/// A user's group membership list, wrapping the `user_groups` config object.
///
/// Initialize from an [`Identity`] (with optional dump data from a previous
/// session) and iterate over v2 closed groups, communities, and legacy groups.
pub struct UserGroups {
    conf: ConfigObject,
}

impl std::fmt::Debug for UserGroups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserGroups")
            .field("conf", &self.conf)
            .finish()
    }
}

impl UserGroups {
    /// Initialize a user_groups config from the user's ed25519 secret key.
    ///
    /// Pass `None` for `dump` to create a fresh (empty) config, or `Some(bytes)`
    /// to restore from a previously-dumped config state.
    pub fn new(ed25519_secret: &[u8; 64], dump: Option<&[u8]>) -> Result<Self, Error> {
        let mut conf_ptr: *mut ffi::config_object = ptr::null_mut();
        let mut err_buf = [0u8; 256];

        let (dump_ptr, dump_len) = match dump {
            Some(d) => (d.as_ptr(), d.len()),
            None => (ptr::null(), 0),
        };

        let rc = unsafe {
            ffi::user_groups_init(
                &mut conf_ptr,
                ed25519_secret.as_ptr(),
                dump_ptr,
                dump_len,
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(format!(
                "user_groups_init: {}",
                error_buf_to_string(&err_buf)
            )));
        }

        Ok(UserGroups {
            conf: ConfigObject { ptr: conf_ptr },
        })
    }

    /// Fetch the user's group list from the Session network.
    ///
    /// Connects to the Session swarm, retrieves the `user_groups` config
    /// (namespace 5), and merges it into a fresh config object.
    pub fn from_network(identity: &Identity) -> Result<Self, Error> {
        let pool = network::get_snode_pool()?;
        let agent = network::make_agent();
        let swarm = network::get_swarm(&agent, &pool[0], &identity.account_id)?;
        let messages = network::retrieve_messages(
            &agent,
            &swarm[0],
            &identity.account_id,
            network::NAMESPACE_USER_GROUPS,
            &identity.ed25519_secret,
            &identity.ed25519_pubkey,
        )?;

        let ug = Self::new(&identity.ed25519_secret, None)?;

        if !messages.is_empty() {
            let hashes: Vec<CString> = messages
                .iter()
                .filter_map(|(h, _)| CString::new(h.as_str()).ok())
                .collect();
            let hash_ptrs: Vec<*const i8> = hashes.iter().map(|h| h.as_ptr()).collect();
            let data_ptrs: Vec<*const u8> = messages.iter().map(|(_, d)| d.as_ptr()).collect();
            let lengths: Vec<usize> = messages.iter().map(|(_, d)| d.len()).collect();

            let result = unsafe {
                ffi::config_merge(
                    ug.conf.ptr,
                    hash_ptrs.as_ptr(),
                    data_ptrs.as_ptr(),
                    lengths.as_ptr(),
                    messages.len(),
                )
            };
            if !result.is_null() {
                unsafe { libc_free(result as *mut std::ffi::c_void) };
            }
        }

        Ok(ug)
    }

    /// List all v2 closed groups the user belongs to.
    pub fn groups(&self) -> Vec<ClosedGroupInfo> {
        let mut result = Vec::new();
        unsafe {
            let it = ffi::user_groups_iterator_new_groups(self.conf.ptr);
            while !ffi::user_groups_iterator_done(it) {
                let mut info: ffi::ugroups_group_info = std::mem::zeroed();
                if ffi::user_groups_it_is_group(it, &mut info) {
                    result.push(ClosedGroupInfo {
                        id: c_char_array_to_string(&info.id),
                        name: c_char_array_to_string(&info.name),
                        have_secretkey: info.have_secretkey,
                        secretkey: if info.have_secretkey { Some(info.secretkey) } else { None },
                        priority: info.priority,
                        joined_at: info.joined_at,
                        removed_status: info.removed_status,
                        invited: info.invited,
                    });
                }
                ffi::user_groups_iterator_advance(it);
            }
            ffi::user_groups_iterator_free(it);
        }
        result
    }

    /// List all communities (open groups) the user belongs to.
    pub fn communities(&self) -> Vec<CommunityInfo> {
        let mut result = Vec::new();
        unsafe {
            let it = ffi::user_groups_iterator_new_communities(self.conf.ptr);
            while !ffi::user_groups_iterator_done(it) {
                let mut info: ffi::ugroups_community_info = std::mem::zeroed();
                if ffi::user_groups_it_is_community(it, &mut info) {
                    result.push(CommunityInfo {
                        base_url: c_char_array_to_string(&info.base_url),
                        room: c_char_array_to_string(&info.room),
                        pubkey: info.pubkey,
                        priority: info.priority,
                        joined_at: info.joined_at,
                        invited: info.invited,
                    });
                }
                ffi::user_groups_iterator_advance(it);
            }
            ffi::user_groups_iterator_free(it);
        }
        result
    }

    /// List all legacy (v1) closed groups the user belongs to.
    pub fn legacy_groups(&self) -> Vec<LegacyGroupInfo> {
        let mut result = Vec::new();
        unsafe {
            let it = ffi::user_groups_iterator_new_legacy_groups(self.conf.ptr);
            while !ffi::user_groups_iterator_done(it) {
                let mut info: ffi::ugroups_legacy_group_info = std::mem::zeroed();
                if ffi::user_groups_it_is_legacy_group(it, &mut info) {
                    result.push(LegacyGroupInfo {
                        session_id: c_char_array_to_string(&info.session_id),
                        name: c_char_array_to_string(&info.name),
                        priority: info.priority,
                        joined_at: info.joined_at,
                        invited: info.invited,
                    });
                }
                ffi::user_groups_iterator_advance(it);
            }
            ffi::user_groups_iterator_free(it);
        }
        result
    }
}
