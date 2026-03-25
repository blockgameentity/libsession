Yes — both missing pieces are network operations that logically belong in the `libsession` Rust crate rather than the bot. Specifically:

**1. `network::store_message`** — the library has `retrieve_messages` but no counterpart for storing/sending. This is the low-level primitive needed for both TODOs. It would be a `POST /storage_rpc/v1` with `method: "store"`, signed with the sender's ed25519 key, mirroring how `retrieve_messages` works.

**2. `GroupAdmin::push_invite` (or similar)** — after `invite()` generates the `InviteResult`, the library should handle:
   - Storing the `rekey_message` to the group's swarm under the `GROUP_KEYS` namespace (using the group's auth)
   - Constructing and storing the `GroupUpdateInviteMessage` protobuf to the invitee's personal swarm

The C library (`libsession-util`) already has `session_encrypt_for_recipient_deterministic` to encrypt the invite message, and the protobuf definition is in `SessionProtos.proto`. So all the building blocks exist — the Rust wrapper just hasn't exposed the send side yet.

In short: `store_message` in `network.rs` is the core gap, and then `GroupAdmin::push_invite` builds on top of it. Once those exist in the library, the bot's TODOs reduce to a single method call.