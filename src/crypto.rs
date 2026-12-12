use crate::storage::{restrict_file_permissions, restrict_path_permissions};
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
use std::{
    fs::{self, OpenOptions},
    io::{IsTerminal, Write},
    path::Path,
};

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

pub fn load_or_create_wallet(path: &Path, insecure_empty_pass: bool) -> Result<(Wallet, String)> {
    let password = match std::env::var("ORION_WALLET_PASS") {
        Ok(password) => password,
        Err(std::env::VarError::NotPresent) if insecure_empty_pass => String::new(),
        Err(std::env::VarError::NotPresent) if std::io::stdin().is_terminal() => {
            rpassword::prompt_password("Mot de passe du portefeuille : ")
                .context("lecture du mot de passe du portefeuille")?
        }
        Err(std::env::VarError::NotPresent) => {
            return Err(anyhow!(
                "définissez ORION_WALLET_PASS ou lancez Orion dans un terminal; --insecure-empty-pass est dangereux"
            ));
        }
        Err(error) => return Err(error).context("lecture de ORION_WALLET_PASS"),
    };
    ensure_wallet_password(&password, insecure_empty_pass)?;
    if path.exists() {
        let bytes = fs::read(path).context("reading wallet file")?;
        if let Ok(encrypted) = serde_json::from_slice::<EncryptedWallet>(&bytes) {
            return Ok((decrypt_wallet(&encrypted, &password)?, password));
        }
        let wallet: Wallet =
            serde_json::from_slice(&bytes).context("invalid legacy wallet file")?;
        save_encrypted_wallet(path, &wallet, &password)?;
        return Ok((wallet, password));
    }
    let wallet = new_wallet();
    save_encrypted_wallet(path, &wallet, &password)?;
    Ok((wallet, password))
}

fn ensure_wallet_password(password: &str, insecure_empty_pass: bool) -> Result<()> {
    if password.is_empty() && !insecure_empty_pass {
        return Err(anyhow!(
            "le mot de passe du portefeuille ne peut pas être vide; définissez ORION_WALLET_PASS ou saisissez un mot de passe"
        ));
    }
    Ok(())
}

pub fn create_encrypted_wallet(
    directory: &Path,
    password: &str,
    insecure_empty_pass: bool,
) -> Result<Wallet> {
    ensure_wallet_password(password, insecure_empty_pass)?;
    fs::create_dir_all(directory).context("creating wallet directory")?;
    restrict_path_permissions(directory, 0o700, "wallet directory");
    let wallet = new_wallet();
    let path = directory.join(format!("{}.json", wallet.address));
    save_encrypted_wallet(&path, &wallet, password)?;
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
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("wallet path has no file name"))?
        .to_string_lossy();
    let temp = path.with_file_name(format!(".{file_name}-{}.tmp", hex::encode(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .context("creating encrypted wallet temporary file")?;
    restrict_file_permissions(&file, 0o600, "wallet file");
    let write_result = (|| {
        file.write_all(&serde_json::to_vec_pretty(&encrypted)?)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        if path.exists() {
            fs::remove_file(path)?;
        }
        fs::rename(&temp, path)?;
        Ok::<_, anyhow::Error>(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result?;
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
        let message = b"orion";
        let signature = sign(&wallet.secret_key, message).unwrap();
        verify(&wallet.public_key, message, &signature).unwrap();

        let mut changed_message = message.to_vec();
        changed_message[0] ^= 1;
        assert!(verify(&wallet.public_key, &changed_message, &signature).is_err());

        let mut changed_public_key = STANDARD.decode(&wallet.public_key).unwrap();
        changed_public_key[0] ^= 1;
        assert!(verify(&STANDARD.encode(changed_public_key), message, &signature).is_err());

        let mut changed_signature = STANDARD.decode(&signature).unwrap();
        changed_signature[0] ^= 1;
        assert!(verify(
            &wallet.public_key,
            message,
            &STANDARD.encode(changed_signature)
        )
        .is_err());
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
    fn empty_password_requires_explicit_opt_in() {
        assert!(ensure_wallet_password("", false).is_err());
        assert!(ensure_wallet_password("", true).is_ok());
        assert!(ensure_wallet_password("non-empty", false).is_ok());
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
