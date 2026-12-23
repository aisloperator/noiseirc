//! Password hashing and session tokens.

use std::num::NonZeroU32;
use std::sync::OnceLock;

use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, pbkdf2};

const PBKDF2_ITERATIONS: u32 = 600_000;
const ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system random number generator failed");
    b
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Hashes a password as `pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>`.
pub fn hash_password(password: &str) -> String {
    let salt = random_bytes::<16>();
    let mut out = [0u8; 32];
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).unwrap();
    pbkdf2::derive(ALG, iters, &salt, password.as_bytes(), &mut out);
    format!("pbkdf2-sha256${PBKDF2_ITERATIONS}${}${}", hex(&salt), hex(&out))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    let [alg, iters, salt, hash] = parts.as_slice() else { return false };
    if *alg != "pbkdf2-sha256" {
        return false;
    }
    let (Some(iters), Some(salt), Some(hash)) =
        (iters.parse().ok().and_then(NonZeroU32::new), unhex(salt), unhex(hash))
    else {
        return false;
    };
    pbkdf2::verify(ALG, iters, &salt, password.as_bytes(), &hash).is_ok()
}

/// Spends the same time as checking a real password, so that a login for an unknown username
/// is not distinguishable by timing.
pub fn dummy_verify(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let h = DUMMY.get_or_init(|| hash_password("dummy password"));
    let _ = verify_password(password, h);
}

/// A new random session token, as given to the app.
pub fn new_token() -> String {
    hex(&random_bytes::<32>())
}

/// What is stored in the database for a token, so a database leak doesn't leak live sessions.
pub fn token_hash(token: &str) -> String {
    hex(digest::digest(&digest::SHA256, token.as_bytes()).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let h = hash_password("hunter2!");
        assert!(verify_password("hunter2!", &h));
        assert!(!verify_password("hunter3!", &h));
        assert!(!verify_password("hunter2!", "garbage"));
    }
}
