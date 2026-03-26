use std::ffi::CStr;

use crate::ffi;

/// Decrypt a raw swarm message using the receiver's ed25519 secret key.
///
/// Calls `session_decrypt_incoming` from libsession-util and handles all
/// unsafe memory management internally.
///
/// Returns `(sender_session_id, plaintext_bytes)` on success, or `None` if
/// decryption or verification failed.
pub fn decrypt_incoming(ciphertext: &[u8], ed25519_secret: &[u8; 64]) -> Option<(String, Vec<u8>)> {
    let mut session_id_buf = [0u8; 67];
    let mut plaintext_ptr: *mut u8 = std::ptr::null_mut();
    let mut plaintext_len: usize = 0;

    let ok = unsafe {
        ffi::session_decrypt_incoming(
            ciphertext.as_ptr(),
            ciphertext.len(),
            ed25519_secret.as_ptr(),
            session_id_buf.as_mut_ptr() as *mut i8,
            &mut plaintext_ptr,
            &mut plaintext_len,
        )
    };

    if !ok || plaintext_ptr.is_null() {
        return None;
    }

    let session_id = unsafe {
        CStr::from_ptr(session_id_buf.as_ptr() as *const i8)
            .to_string_lossy()
            .into_owned()
    };

    let plaintext = unsafe { std::slice::from_raw_parts(plaintext_ptr, plaintext_len).to_vec() };

    unsafe { crate::libc_free(plaintext_ptr as *mut std::ffi::c_void) };

    Some((session_id, plaintext))
}
