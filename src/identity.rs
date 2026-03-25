use std::fmt;
use std::sync::LazyLock;

use crate::{ffi, hex_encode, Error};

/// English wordlist for Session mnemonics (1626 words).
const MNEMONIC_WORDLIST: &str = include_str!("english.txt");

/// Parsed wordlist, initialized once on first use.
static WORDLIST: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| MNEMONIC_WORDLIST.lines().collect());

/// Decode a 13-word Session recovery mnemonic into a 16-byte seed.
///
/// The mnemonic format uses groups of 3 words, each encoding 4 bytes.
/// The 13th word is a checksum word verified with CRC32.
fn decode_mnemonic(mnemonic: &str) -> Result<[u8; 16], Error> {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if words.len() != 13 {
        return Err(Error::InvalidMnemonic(format!(
            "expected 13 words, got {}",
            words.len()
        )));
    }

    let wordlist = &*WORDLIST;
    let n = wordlist.len() as u32;

    // Map words to indices (prefix-matched to first 3 chars, like Session does)
    let indices: Vec<u32> = words
        .iter()
        .map(|word| {
            let prefix: String = word.chars().take(3).collect();
            wordlist
                .iter()
                .position(|w| {
                    let wp: String = w.chars().take(3).collect();
                    wp == prefix
                })
                .map(|i| i as u32)
                .ok_or_else(|| Error::InvalidMnemonic(format!("unknown word: {word}")))
        })
        .collect::<Result<_, _>>()?;

    // Verify checksum (last word)
    let trimmed: Vec<String> = words.iter().map(|w| w.chars().take(3).collect()).collect();
    let checksum_str: String = trimmed[..12].join("");
    let crc = crc32_simple(checksum_str.as_bytes());
    let expected_idx = indices[(crc % 12) as usize];
    if indices[12] != expected_idx {
        return Err(Error::InvalidMnemonic("checksum mismatch".into()));
    }

    // Decode groups of 3 words into 4 bytes each
    let mut seed = [0u8; 16];
    for i in 0..4 {
        let w1 = indices[i * 3];
        let w2 = indices[i * 3 + 1];
        let w3 = indices[i * 3 + 2];

        let val = w1
            .wrapping_add(n.wrapping_mul(((n.wrapping_sub(w1)).wrapping_add(w2)) % n))
            .wrapping_add(
                n.wrapping_mul(n)
                    .wrapping_mul(((n.wrapping_sub(w2)).wrapping_add(w3)) % n),
            );

        seed[i * 4] = (val & 0xff) as u8;
        seed[i * 4 + 1] = ((val >> 8) & 0xff) as u8;
        seed[i * 4 + 2] = ((val >> 16) & 0xff) as u8;
        seed[i * 4 + 3] = ((val >> 24) & 0xff) as u8;
    }

    Ok(seed)
}

/// CRC32 (IEEE polynomial) used for mnemonic checksum verification.
fn crc32_simple(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFFFFFF
}

/// A Session user identity derived from a recovery mnemonic or seed.
///
/// Contains the full set of cryptographic keys needed to act as a Session user:
/// ed25519 (for signing) and x25519 / curve25519 (for encryption), plus the
/// human-readable account ID.
///
/// # Key derivation chain
///
/// ```text
/// 13-word mnemonic
///   → decode → 16-byte seed
///   → pad to 32 bytes (zero-filled)
///   → ed25519_key_pair_seed()  → ed25519 pubkey + secret
///   → to_curve25519_pubkey()   → x25519 pubkey
///   → to_curve25519_seckey()   → x25519 secret
///   → "05" + hex(x25519 pubkey) = Account ID
/// ```
pub struct Identity {
    /// The 16-byte seed extracted from the mnemonic.
    pub seed: [u8; 16],
    /// 32-byte ed25519 public key (used for signing / verification).
    pub ed25519_pubkey: [u8; 32],
    /// 64-byte ed25519 secret key (libsodium format: seed | pubkey).
    pub ed25519_secret: [u8; 64],
    /// 32-byte x25519 public key (used for Diffie-Hellman / encryption).
    pub x25519_pubkey: [u8; 32],
    /// 32-byte x25519 secret key.
    pub x25519_secret: [u8; 32],
    /// The 66-character hex Session account ID (`"05"` + x25519 pubkey hex).
    pub account_id: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("account_id", &self.account_id)
            .field("ed25519_pubkey", &hex_encode(&self.ed25519_pubkey))
            .field("ed25519_secret", &"[REDACTED]")
            .field("x25519_pubkey", &hex_encode(&self.x25519_pubkey))
            .field("x25519_secret", &"[REDACTED]")
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl Identity {
    /// Recover a full Session identity from a 13-word recovery mnemonic.
    ///
    /// The mnemonic is the "recovery password" shown when a Session account is
    /// first created.  Words are separated by spaces; only the first three
    /// characters of each word are significant.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidMnemonic`] if the word count is wrong, a word is
    /// not in the wordlist, or the checksum does not match.
    pub fn from_mnemonic(mnemonic: &str) -> Result<Self, Error> {
        let seed = decode_mnemonic(mnemonic)?;
        Self::from_seed(seed)
    }

    /// Derive a full Session identity from a raw 16-byte seed.
    ///
    /// This is the same seed that [`from_mnemonic`](Self::from_mnemonic)
    /// extracts internally.
    pub fn from_seed(seed: [u8; 16]) -> Result<Self, Error> {
        let mut padded_seed = [0u8; 32];
        padded_seed[..16].copy_from_slice(&seed);

        let mut ed25519_pubkey = [0u8; 32];
        let mut ed25519_secret = [0u8; 64];
        if !unsafe {
            ffi::session_ed25519_key_pair_seed(
                padded_seed.as_ptr(),
                ed25519_pubkey.as_mut_ptr(),
                ed25519_secret.as_mut_ptr(),
            )
        } {
            return Err(Error::KeyDerivationFailed);
        }

        let mut x25519_pubkey = [0u8; 32];
        let mut x25519_secret = [0u8; 32];
        if !unsafe {
            ffi::session_to_curve25519_pubkey(ed25519_pubkey.as_ptr(), x25519_pubkey.as_mut_ptr())
        } {
            return Err(Error::KeyDerivationFailed);
        }
        if !unsafe {
            ffi::session_to_curve25519_seckey(
                ed25519_secret.as_ptr(),
                x25519_secret.as_mut_ptr(),
            )
        } {
            return Err(Error::KeyDerivationFailed);
        }

        let account_id = format!("05{}", hex_encode(&x25519_pubkey));

        Ok(Identity {
            seed,
            ed25519_pubkey,
            ed25519_secret,
            x25519_pubkey,
            x25519_secret,
            account_id,
        })
    }
}
