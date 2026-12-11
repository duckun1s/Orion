use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD, Engine};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use serde::{Deserialize, Serialize};
use std::{fs, io::IsTerminal, path::Path};

const WALLET_VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;

#[derive(Serialize, Deserialize)]
struct EncryptedWallet {
    version: u8,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Wallet {
    pub address: String,
    pub public_key: String,
    pub secret_key: String,
}

pub fn new_wallet() -> Wallet {
    let (public_key, secret_key) = mldsa65::keypair();
    Wallet {
        address: address_from_public_key(public_key.as_bytes()),
        public_key: STANDARD.encode(public_key.as_bytes()),
        secret_key: STANDARD.encode(secret_key.as_bytes()),
    }
}

pub fn address_from_public_key(public_key: &[u8]) -> String {
    format!("orn1{}", hex::encode(blake3::hash(public_key).as_bytes()))
}

pub fn sign(secret_key: &str, message: &[u8]) -> Result<String> {
    let bytes = STANDARD
        .decode(secret_key)
        .context("secret_key is not valid base64")?;
    let secret = mldsa65::SecretKey::from_bytes(&bytes).map_err(|e| anyhow!("{e}"))?;
    Ok(STANDARD.encode(mldsa65::detached_sign(message, &secret).as_bytes()))
}

pub fn verify(public_key: &str, message: &[u8], signature: &str) -> Result<()> {
    let key_bytes = STANDARD
        .decode(public_key)
        .context("public_key is not valid base64")?;
    let signature_bytes = STANDARD
        .decode(signature)
        .context("signature is not valid base64")?;
    let key = mldsa65::PublicKey::from_bytes(&key_bytes).map_err(|e| anyhow!("{e}"))?;
    let signature =
        mldsa65::DetachedSignature::from_bytes(&signature_bytes).map_err(|e| anyhow!("{e}"))?;
    mldsa65::verify_detached_signature(&signature, message, &key)
        .map_err(|e| anyhow!("invalid ML-DSA-65 signature: {e}"))
}

pub fn load_or_create_wallet(path: &Path) -> Result<Wallet> {
    let password = match std::env::var("ORION_WALLET_PASS") {
        Ok(password) => password,
        Err(std::env::VarError::NotPresent) if std::io::stdin().is_terminal() => {
            rpassword::prompt_password(
                "Wallet password (press Enter for unprotected auto-unlock): ",
            )
            .context("reading wallet password")?
        }
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(error) => return Err(error).context("reading ORION_WALLET_PASS"),
    };
    if path.exists() {
        let bytes = fs::read(path).context("reading wallet file")?;
        if let Ok(encrypted) = serde_json::from_slice::<EncryptedWallet>(&bytes) {
            return decrypt_wallet(&encrypted, &password);
        }
        let wallet: Wallet =
            serde_json::from_slice(&bytes).context("invalid legacy wallet file")?;
        save_encrypted_wallet(path, &wallet, &password)?;
        return Ok(wallet);
    }
    let wallet = new_wallet();
    save_encrypted_wallet(path, &wallet, &password)?;
    Ok(wallet)
}

fn save_encrypted_wallet(path: &Path, wallet: &Wallet, password: &str) -> Result<()> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|error| anyhow!("generating wallet salt: {error}"))?;
    getrandom::fill(&mut nonce).map_err(|error| anyhow!("generating wallet nonce: {error}"))?;
    let key = wallet_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|error| anyhow!("{error}"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            serde_json::to_vec(wallet)?.as_ref(),
        )
        .map_err(|_| anyhow!("encrypting wallet"))?;
    let encrypted = EncryptedWallet {
        version: WALLET_VERSION,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
    };
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, serde_json::to_vec_pretty(&encrypted)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&temp, path)?;
    Ok(())
}

fn decrypt_wallet(encrypted: &EncryptedWallet, password: &str) -> Result<Wallet> {
    if encrypted.version != WALLET_VERSION {
        return Err(anyhow!("unsupported encrypted wallet version"));
    }
    let salt = STANDARD
        .decode(&encrypted.salt)
        .context("invalid wallet salt")?;
    let nonce = STANDARD
        .decode(&encrypted.nonce)
        .context("invalid wallet nonce")?;
    let ciphertext = STANDARD
        .decode(&encrypted.ciphertext)
        .context("invalid wallet ciphertext")?;
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| anyhow!("invalid wallet nonce length"))?;
    let key = wallet_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|error| anyhow!("{error}"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| anyhow!("wallet password is incorrect or wallet file is corrupted"))?;
    serde_json::from_slice(&plaintext).context("invalid decrypted wallet")
}

fn wallet_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut password_key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut password_key)
        .map_err(|error| anyhow!("deriving wallet encryption key: {error}"))?;
    let mut hasher = blake3::Hasher::new_derive_key("Orion wallet encryption v1");
    hasher.update(&password_key);
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_verified_and_bound_to_the_message() {
        let wallet = new_wallet();
        let signature = sign(&wallet.secret_key, b"orion").unwrap();
        verify(&wallet.public_key, b"orion", &signature).unwrap();
        assert!(verify(&wallet.public_key, b"not orion", &signature).is_err());
    }

    #[test]
    fn encrypted_wallet_requires_the_correct_password() {
        let wallet = new_wallet();
        let salt = [7u8; SALT_LEN];
        let nonce = [9u8; NONCE_LEN];
        let key = wallet_key("test passphrase", &salt).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let encrypted = EncryptedWallet {
            version: WALLET_VERSION,
            salt: STANDARD.encode(salt),
            nonce: STANDARD.encode(nonce),
            ciphertext: STANDARD.encode(
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        serde_json::to_vec(&wallet).unwrap().as_ref(),
                    )
                    .unwrap(),
            ),
        };
        assert_eq!(
            decrypt_wallet(&encrypted, "test passphrase")
                .unwrap()
                .address,
            wallet.address
        );
        assert!(decrypt_wallet(&encrypted, "wrong passphrase").is_err());
    }

    #[test]
    fn wallet_file_is_encrypted_at_rest() {
        let directory = std::env::temp_dir().join(format!(
            "orion-wallet-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("wallet.json");
        let wallet = new_wallet();
        save_encrypted_wallet(&path, &wallet, "wallet test password").unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&wallet.secret_key));
        let encrypted: EncryptedWallet = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            decrypt_wallet(&encrypted, "wallet test password")
                .unwrap()
                .secret_key,
            wallet.secret_key
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
