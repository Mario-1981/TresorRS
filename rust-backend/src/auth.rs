use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256};

const KDBX_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?";

pub fn load_master_key_from_env() -> [u8; 32] {
    if let Ok(raw) = std::env::var("VAULT_ENCRYPTION_KEY") {
        let trimmed = raw.trim();
        if trimmed.len() >= 16 {
            let mut hasher = Sha256::new();
            hasher.update(trimmed.as_bytes());
            return hasher.finalize().into();
        }
    }
    let mut ephemeral = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral);
    ephemeral
}

pub fn generate_kdbx_password(len: usize) -> String {
    let mut rng = OsRng;
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..KDBX_ALPHABET.len());
            KDBX_ALPHABET[idx] as char
        })
        .collect()
}

pub fn hash_password(secret: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(secret.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

pub fn verify_password(secret: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .ok()
        .and_then(|parsed| Argon2::default().verify_password(secret.as_bytes(), &parsed).ok())
        .is_some()
}

pub fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> Result<String, aes_gcm::Error> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256-GCM key");
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())?;
    Ok(format!(
        "gcm${}${}",
        STANDARD.encode(nonce_bytes),
        STANDARD.encode(ciphertext)
    ))
}

pub fn decrypt_secret(key: &[u8; 32], encoded: &str) -> Result<String, String> {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 3 || parts[0] != "gcm" {
        return Err("Ungültiges Ciphertext-Format".into());
    }
    let nonce_bytes = STANDARD.decode(parts[1]).map_err(|e| e.to_string())?;
    let ciphertext = STANDARD.decode(parts[2]).map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|e| e.to_string())?;
    String::from_utf8(plain).map_err(|e| e.to_string())
}
