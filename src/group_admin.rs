use std::ffi::{CStr, CString};
use std::fmt;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{error_buf_to_string, ffi, hex_encode, libc_free, network, ConfigObject, Error, GroupKeysHandle, RekeyMessage};

/// Admin handle for a Session v2 closed group.
///
/// Wraps the three libsession-util config objects (info, members, keys) and
/// exposes a safe API for group lifecycle operations.
///
/// # Lifecycle
///
/// 1. **Create** a brand-new group with [`GroupAdmin::new`], then call
///    [`set_name`](GroupAdmin::set_name) and [`rekey`](GroupAdmin::rekey)
///    (the initial rekey is mandatory).
/// 2. **Invite** members with [`invite`](GroupAdmin::invite).
/// 3. After the invite message is delivered, call
///    [`mark_invite_sent`](GroupAdmin::mark_invite_sent).
/// 4. **Persist** the group state with `config_dump` / `groups_keys_dump`
///    (exposed via the raw FFI if needed) and restore later with
///    [`GroupAdmin::load`].
pub struct GroupAdmin {
    info: ConfigObject,
    members: ConfigObject,
    keys: GroupKeysHandle,
    admin_secret: [u8; 64],
    user_ed25519_secret: [u8; 64],
}

impl fmt::Debug for GroupAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupAdmin")
            .field("info", &self.info)
            .field("members", &self.members)
            .field("keys", &self.keys)
            .field("admin_secret", &"[REDACTED]")
            .field("user_ed25519_secret", &"[REDACTED]")
            .finish()
    }
}

/// Result of a [`GroupAdmin::invite`] call.
///
/// Contains every piece of data needed to complete the invite on the network,
/// matching the same protocol as the official Session Android client.
#[derive(Debug)]
pub struct InviteResult {
    /// Encrypted key supplement to push to the `GROUP_KEYS` swarm namespace.
    ///
    /// Only present when `share_history` was `true` — gives the invitee
    /// decryption keys for messages that predate their membership.
    pub key_supplement: Option<Vec<u8>>,

    /// Rekey message to push to the `GROUP_KEYS` swarm namespace.
    ///
    /// Always generated; rotates the group encryption key so that the new
    /// member list is reflected.
    pub rekey_message: RekeyMessage,

    /// 100-byte subaccount auth data to include in the invite message sent
    /// to the invitee (`memberAuthData` in the protobuf).
    ///
    /// The invitee uses this to authenticate read/write requests to the
    /// group swarm via `swarm_subaccount_sign`.
    pub member_auth_data: [u8; 100],

    /// 36-byte subaccount token for the `unrevoke_subaccount` snode RPC.
    ///
    /// Should be submitted to the group swarm so the invitee is not blocked
    /// if a prior revocation exists.
    pub subaccount_token: [u8; 36],

    /// 64-byte ed25519 signature over `"INVITE{session_id}{timestamp}"`,
    /// signed with the group's admin key.
    ///
    /// Include this in the `GroupUpdateInviteMessage` protobuf sent to the
    /// invitee's personal swarm.
    pub admin_signature: [u8; 64],

    /// Unix timestamp (milliseconds) embedded in the admin signature.
    pub signature_timestamp: i64,
}

impl GroupAdmin {
    /// Create a brand-new group.
    ///
    /// After creation you **must** call [`rekey`](Self::rekey) before the
    /// group can be used.
    ///
    /// # Arguments
    ///
    /// * `user_ed25519_secret` — 64-byte ed25519 secret key of the *admin user*.
    /// * `group_ed25519_pubkey` — 32-byte ed25519 public key of the *group*.
    /// * `group_ed25519_secret` — 64-byte ed25519 secret key of the *group*
    ///   (only admins possess this).
    pub fn new(
        user_ed25519_secret: &[u8; 64],
        group_ed25519_pubkey: &[u8; 32],
        group_ed25519_secret: &[u8; 64],
    ) -> Result<Self, Error> {
        let mut info_ptr: *mut ffi::config_object = ptr::null_mut();
        let mut members_ptr: *mut ffi::config_object = ptr::null_mut();
        let mut keys_ptr: *mut ffi::config_group_keys = ptr::null_mut();
        let mut err_buf = [0u8; 256];

        let rc = unsafe {
            ffi::groups_info_init(
                &mut info_ptr,
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                ptr::null(),
                0,
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(format!(
                "groups_info_init: {}",
                error_buf_to_string(&err_buf)
            )));
        }
        let info = ConfigObject { ptr: info_ptr };

        let rc = unsafe {
            ffi::groups_members_init(
                &mut members_ptr,
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                ptr::null(),
                0,
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(format!(
                "groups_members_init: {}",
                error_buf_to_string(&err_buf)
            )));
        }
        let members = ConfigObject { ptr: members_ptr };

        let rc = unsafe {
            ffi::groups_keys_init(
                &mut keys_ptr,
                user_ed25519_secret.as_ptr(),
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                info.ptr,
                members.ptr,
                ptr::null(),
                0,
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(format!(
                "groups_keys_init: {}",
                error_buf_to_string(&err_buf)
            )));
        }
        let keys = GroupKeysHandle { ptr: keys_ptr };

        let mut admin_secret = [0u8; 64];
        admin_secret.copy_from_slice(group_ed25519_secret);

        let mut user_secret = [0u8; 64];
        user_secret.copy_from_slice(user_ed25519_secret);

        Ok(GroupAdmin {
            info,
            members,
            keys,
            admin_secret,
            user_ed25519_secret: user_secret,
        })
    }

    /// Restore a group from previously-dumped config state.
    ///
    /// The three `*_dump` byte slices come from earlier calls to
    /// `config_dump` (for info and members) and `groups_keys_dump` (for keys).
    pub fn load(
        user_ed25519_secret: &[u8; 64],
        group_ed25519_pubkey: &[u8; 32],
        group_ed25519_secret: &[u8; 64],
        info_dump: &[u8],
        members_dump: &[u8],
        keys_dump: &[u8],
    ) -> Result<Self, Error> {
        let mut info_ptr: *mut ffi::config_object = ptr::null_mut();
        let mut members_ptr: *mut ffi::config_object = ptr::null_mut();
        let mut keys_ptr: *mut ffi::config_group_keys = ptr::null_mut();
        let mut err_buf = [0u8; 256];

        let rc = unsafe {
            ffi::groups_info_init(
                &mut info_ptr,
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                info_dump.as_ptr(),
                info_dump.len(),
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(error_buf_to_string(&err_buf)));
        }
        let info = ConfigObject { ptr: info_ptr };

        let rc = unsafe {
            ffi::groups_members_init(
                &mut members_ptr,
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                members_dump.as_ptr(),
                members_dump.len(),
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(error_buf_to_string(&err_buf)));
        }
        let members = ConfigObject { ptr: members_ptr };

        let rc = unsafe {
            ffi::groups_keys_init(
                &mut keys_ptr,
                user_ed25519_secret.as_ptr(),
                group_ed25519_pubkey.as_ptr(),
                group_ed25519_secret.as_ptr(),
                info.ptr,
                members.ptr,
                keys_dump.as_ptr(),
                keys_dump.len(),
                err_buf.as_mut_ptr() as *mut i8,
            )
        };
        if rc != 0 {
            return Err(Error::InitFailed(error_buf_to_string(&err_buf)));
        }
        let keys = GroupKeysHandle { ptr: keys_ptr };

        let mut admin_secret = [0u8; 64];
        admin_secret.copy_from_slice(group_ed25519_secret);

        let mut user_secret = [0u8; 64];
        user_secret.copy_from_slice(user_ed25519_secret);

        Ok(GroupAdmin {
            info,
            members,
            keys,
            admin_secret,
            user_ed25519_secret: user_secret,
        })
    }

    /// Set the human-readable group name (max 100 UTF-8 bytes; longer names
    /// are silently truncated by libsession-util).
    pub fn set_name(&mut self, name: &str) -> Result<(), Error> {
        let c_name = CString::new(name).map_err(|_| Error::InitFailed("invalid name".into()))?;
        let rc = unsafe { ffi::groups_info_set_name(self.info.ptr, c_name.as_ptr()) };
        if rc != 0 {
            return Err(Error::InitFailed("failed to set group name".into()));
        }
        Ok(())
    }

    /// Generate a new group encryption key.
    ///
    /// **Must** be called once after [`new`](Self::new) before any other
    /// operations.  Also called internally by [`invite`](Self::invite) to
    /// rotate the key when membership changes.
    ///
    /// Returns a [`RekeyMessage`] that should be pushed to the `GROUP_KEYS`
    /// swarm namespace.
    pub fn rekey(&mut self) -> Result<RekeyMessage, Error> {
        let mut out: *const u8 = ptr::null();
        let mut outlen: usize = 0;
        let ok = unsafe {
            ffi::groups_keys_rekey(
                self.keys.ptr,
                self.info.ptr,
                self.members.ptr,
                &mut out,
                &mut outlen,
            )
        };
        if !ok {
            return Err(Error::RekeyFailed);
        }
        Ok(RekeyMessage(
            unsafe { std::slice::from_raw_parts(out, outlen) }.to_vec(),
        ))
    }

    /// Invite a Session account to this group.
    ///
    /// Implements the same protocol flow as session-android's
    /// `GroupManagerV2Impl.inviteMembersInternal()`:
    ///
    /// 1. Add the member to the members config with `INVITE_NOT_SENT` status.
    /// 2. If `share_history` is `true`, generate a **key supplement** so the
    ///    invitee can decrypt messages from before they joined.
    /// 3. **Rekey** the group (new encryption key for the updated member list).
    /// 4. Create **subaccount auth data** — the invitee needs this to
    ///    authenticate with the group swarm.
    /// 5. Obtain a **subaccount token** for the `unrevoke_subaccount` snode
    ///    RPC (in case the member was previously removed).
    /// 6. Produce an **admin signature** over `"INVITE{session_id}{timestamp}"`
    ///    — the invitee verifies this to trust the invite.
    pub fn invite(
        &mut self,
        session_id: &str,
        share_history: bool,
    ) -> Result<InviteResult, Error> {
        let c_sid =
            CString::new(session_id).map_err(|_| Error::InvalidSessionId(session_id.into()))?;
        if !unsafe { ffi::session_id_is_valid(c_sid.as_ptr()) } {
            return Err(Error::InvalidSessionId(session_id.into()));
        }
        if !unsafe { ffi::groups_keys_is_admin(self.keys.ptr) } {
            return Err(Error::NotAdmin);
        }

        // 1. Add member to config
        let mut member: ffi::config_group_member = unsafe { std::mem::zeroed() };
        if !unsafe {
            ffi::groups_members_get_or_construct(self.members.ptr, &mut member, c_sid.as_ptr())
        } {
            return Err(Error::InvalidSessionId(session_id.into()));
        }
        member.supplement = share_history;
        if !unsafe { ffi::groups_members_set(self.members.ptr, &member) } {
            return Err(Error::MemberSetFailed);
        }
        if !unsafe { ffi::groups_members_set_invite_not_sent(self.members.ptr, c_sid.as_ptr()) } {
            return Err(Error::InviteFailed);
        }

        // 2. Key supplement (optional)
        let key_supplement = if share_history {
            let sid_ptr: *const *const i8 = &c_sid.as_ptr();
            let mut msg_ptr: *mut u8 = ptr::null_mut();
            let mut msg_len: usize = 0;
            if !unsafe {
                ffi::groups_keys_key_supplement(
                    self.keys.ptr,
                    sid_ptr,
                    1,
                    &mut msg_ptr,
                    &mut msg_len,
                )
            } {
                return Err(Error::KeySupplementFailed);
            }
            let data = unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) }.to_vec();
            unsafe { libc_free(msg_ptr as *mut std::ffi::c_void) };
            Some(data)
        } else {
            None
        };

        // 3. Rekey
        let rekey_message = self.rekey()?;

        // 4. Subaccount auth data (memberAuthData)
        let mut member_auth_data = [0u8; 100];
        if !unsafe {
            ffi::groups_keys_swarm_make_subaccount(
                self.keys.ptr,
                c_sid.as_ptr(),
                member_auth_data.as_mut_ptr(),
            )
        } {
            return Err(Error::SubaccountFailed);
        }

        // 5. Subaccount token for unrevoke_subaccount
        let mut subaccount_token = [0u8; 36];
        if !unsafe {
            ffi::groups_keys_swarm_subaccount_token(
                self.keys.ptr,
                c_sid.as_ptr(),
                subaccount_token.as_mut_ptr(),
            )
        } {
            return Err(Error::SubaccountFailed);
        }

        // 6. Admin signature
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;
        let sig_message = format!("INVITE{session_id}{timestamp}");
        let mut admin_signature = [0u8; 64];
        if !unsafe {
            ffi::session_ed25519_sign(
                self.admin_secret.as_ptr(),
                sig_message.as_ptr(),
                sig_message.len(),
                admin_signature.as_mut_ptr(),
            )
        } {
            return Err(Error::SigningFailed);
        }

        Ok(InviteResult {
            key_supplement,
            rekey_message,
            member_auth_data,
            subaccount_token,
            admin_signature,
            signature_timestamp: timestamp,
        })
    }

    /// Perform the full network invite flow for a Session account.
    ///
    /// This method combines [`invite`](Self::invite) with all required network
    /// operations to deliver the invite:
    ///
    /// 1. Calls [`invite`](Self::invite) to generate cryptographic material.
    /// 2. Pushes the rekey message (and optional key supplement) to the group
    ///    swarm under namespace [`NAMESPACE_GROUP_KEYS`](network::NAMESPACE_GROUP_KEYS).
    /// 3. Builds, encrypts, and pushes a `GroupUpdateInviteMessage` protobuf to
    ///    the invitee's personal swarm (namespace 0).
    /// 4. Calls [`mark_invite_sent`](Self::mark_invite_sent).
    ///
    /// # Arguments
    ///
    /// * `session_id` — The invitee's `"05..."` 66-hex-char Session ID.
    /// * `share_history` — When `true`, include a key supplement so the
    ///   invitee can decrypt messages that predate their membership.
    pub fn push_invite(
        &mut self,
        session_id: &str,
        share_history: bool,
    ) -> Result<(), Error> {
        // Step 1: Generate cryptographic invite material.
        let invite = self.invite(session_id, share_history)?;

        // Step 2: Derive group identity from admin_secret.
        // libsodium ed25519 SK format: seed (32 bytes) || pubkey (32 bytes).
        let mut group_ed25519_pubkey = [0u8; 32];
        group_ed25519_pubkey.copy_from_slice(&self.admin_secret[32..64]);
        let group_session_id = format!("03{}", hex_encode(&group_ed25519_pubkey));

        // Step 3: Read the group name (may be null).
        let group_name: String = {
            let raw = unsafe { ffi::groups_info_get_name(self.info.ptr) };
            if raw.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(raw) }
                    .to_string_lossy()
                    .into_owned()
            }
        };

        // Step 4: Set up network agent and resolve the group swarm.
        let agent = network::make_agent();
        let pool = network::get_snode_pool()?;
        let group_swarm = network::get_swarm(&agent, &pool[0], &group_session_id)?;
        let group_snode = &group_swarm[0];

        // Step 5a: Store the rekey message to the group swarm (namespace 12, TTL 30 days).
        const TTL_30_DAYS_MS: i64 = 30 * 24 * 60 * 60 * 1000;
        network::store_message(
            &agent,
            group_snode,
            &group_session_id,
            network::NAMESPACE_GROUP_KEYS,
            TTL_30_DAYS_MS,
            invite.rekey_message.as_bytes(),
            &self.admin_secret,
            &group_ed25519_pubkey,
        )?;

        // Step 5b: Optionally store the key supplement to the same snode.
        if let Some(ref supplement) = invite.key_supplement {
            network::store_message(
                &agent,
                group_snode,
                &group_session_id,
                network::NAMESPACE_GROUP_KEYS,
                TTL_30_DAYS_MS,
                supplement,
                &self.admin_secret,
                &group_ed25519_pubkey,
            )?;
        }

        // Step 6: Parse the invitee's x25519 pubkey from session_id[2..] (64 hex chars → 32 bytes).
        let hex_part = session_id.get(2..).ok_or_else(|| {
            Error::InvalidSessionId(session_id.into())
        })?;
        if hex_part.len() != 64 {
            return Err(Error::InvalidSessionId(session_id.into()));
        }
        let mut recipient_x25519 = [0u8; 32];
        for (i, chunk) in hex_part.as_bytes().chunks(2).enumerate() {
            let hi = hex_nibble(chunk[0])
                .ok_or_else(|| Error::InvalidSessionId(session_id.into()))?;
            let lo = hex_nibble(chunk[1])
                .ok_or_else(|| Error::InvalidSessionId(session_id.into()))?;
            recipient_x25519[i] = (hi << 4) | lo;
        }

        // Step 7: Hand-encode the GroupUpdateMessage protobuf.
        //
        // message GroupUpdateInviteMessage {
        //   required string groupSessionId = 1;  // wire type 2
        //   required string name           = 2;  // wire type 2
        //   required bytes  memberAuthData = 3;  // wire type 2
        //   required bytes  adminSignature = 4;  // wire type 2
        // }
        // message GroupUpdateMessage {
        //   optional GroupUpdateInviteMessage inviteMessage = 1;  // wire type 2
        // }
        let invite_msg_bytes = {
            let mut buf = Vec::new();
            // field 1: groupSessionId
            encode_proto_string(&mut buf, 1, group_session_id.as_bytes());
            // field 2: name
            encode_proto_string(&mut buf, 2, group_name.as_bytes());
            // field 3: memberAuthData
            encode_proto_string(&mut buf, 3, &invite.member_auth_data);
            // field 4: adminSignature
            encode_proto_string(&mut buf, 4, &invite.admin_signature);
            buf
        };

        let group_update_bytes = {
            let mut buf = Vec::new();
            // field 1: inviteMessage (embedded message, wire type 2)
            encode_proto_string(&mut buf, 1, &invite_msg_bytes);
            buf
        };

        // Step 8: Encrypt the serialized GroupUpdateMessage for the invitee.
        let mut ciphertext_ptr: *mut u8 = ptr::null_mut();
        let mut ciphertext_len: usize = 0;
        let ok = unsafe {
            ffi::session_encrypt_for_recipient_deterministic(
                group_update_bytes.as_ptr(),
                group_update_bytes.len(),
                self.user_ed25519_secret.as_ptr(),
                recipient_x25519.as_ptr(),
                &mut ciphertext_ptr,
                &mut ciphertext_len,
            )
        };
        if !ok || ciphertext_ptr.is_null() {
            return Err(Error::SigningFailed);
        }
        let ciphertext =
            unsafe { std::slice::from_raw_parts(ciphertext_ptr, ciphertext_len) }.to_vec();
        unsafe { libc_free(ciphertext_ptr as *mut std::ffi::c_void) };

        // Step 9: Resolve the invitee's personal swarm and store the encrypted invite.
        let invitee_swarm = network::get_swarm(&agent, &pool[0], session_id)?;
        let invitee_snode = &invitee_swarm[0];

        let mut user_ed25519_pubkey = [0u8; 32];
        user_ed25519_pubkey.copy_from_slice(&self.user_ed25519_secret[32..64]);

        const TTL_14_DAYS_MS: i64 = 14 * 24 * 60 * 60 * 1000;
        network::store_message(
            &agent,
            invitee_snode,
            session_id,
            0, // DEFAULT namespace
            TTL_14_DAYS_MS,
            &ciphertext,
            &self.user_ed25519_secret,
            &user_ed25519_pubkey,
        )?;

        // Step 10: Mark the invite as sent in the members config.
        self.mark_invite_sent(session_id)?;

        Ok(())
    }

    /// Update the member's invite status to "sent".
    ///
    /// Call this after the `GroupUpdateInviteMessage` has been successfully
    /// delivered to the invitee's personal swarm.
    pub fn mark_invite_sent(&mut self, session_id: &str) -> Result<(), Error> {
        let c_sid =
            CString::new(session_id).map_err(|_| Error::InvalidSessionId(session_id.into()))?;
        if !unsafe { ffi::groups_members_set_invite_sent(self.members.ptr, c_sid.as_ptr()) } {
            return Err(Error::InviteFailed);
        }
        Ok(())
    }
}

// ── Private helpers ──────────────────────────────────────────────────────────

/// Decode a single ASCII hex nibble (`'0'`–`'9'`, `'a'`–`'f'`, `'A'`–`'F'`)
/// into its numeric value, returning `None` for invalid characters.
#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Append a protobuf field with wire type 2 (length-delimited) to `buf`.
///
/// Encodes the field tag as a varint (`field_number << 3 | 2`), then encodes
/// the payload length as a varint, then appends the payload bytes.
///
/// The varint encoder is correct for lengths >= 128.
fn encode_proto_string(buf: &mut Vec<u8>, field_number: u32, value: &[u8]) {
    // wire type 2 = length-delimited
    let tag = (field_number << 3) | 2;
    encode_varint(buf, tag as u64);
    encode_varint(buf, value.len() as u64);
    buf.extend_from_slice(value);
}

/// Encode an unsigned 64-bit integer as a protobuf base-128 varint.
fn encode_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        // Take the low 7 bits.
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            // More bytes follow: set the MSB continuation bit.
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}
