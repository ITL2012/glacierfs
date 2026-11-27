use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::Path;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveryBundle {
    pub format_version: u16,
    pub vault_id: Uuid,
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub nonce: [u8; 24],
    pub wrapped_master_key: Vec<u8>,
}

#[derive(Clone)]
pub struct Keyring {
    vault_id: Uuid,
    master_key: Zeroizing<[u8; 32]>,
}

impl Keyring {
    #[must_use]
    pub const fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    pub fn create(vault_id: Uuid) -> (Self, Zeroizing<[u8; 32]>) {
        let mut master_key = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(&mut *master_key);
        (
            Self {
                vault_id,
                master_key: master_key.clone(),
            },
            master_key,
        )
    }

    pub fn from_master(vault_id: Uuid, master_key: [u8; 32]) -> Self {
        Self {
            vault_id,
            master_key: Zeroizing::new(master_key),
        }
    }

    pub fn derive(&self, purpose: &'static str, object_id: Uuid) -> Zeroizing<[u8; 32]> {
        let hkdf = Hkdf::<Sha256>::new(Some(self.vault_id.as_bytes()), &*self.master_key);
        let mut info = Vec::with_capacity(purpose.len() + 17);
        info.extend_from_slice(purpose.as_bytes());
        info.push(0);
        info.extend_from_slice(object_id.as_bytes());
        let mut key = Zeroizing::new([0_u8; 32]);
        hkdf.expand(&info, &mut *key)
            .expect("HKDF output length is valid");
        key
    }

    pub fn record_key(&self, record_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/record", record_id)
    }

    pub fn pack_index_key(&self, pack_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/pack-index", pack_id)
    }

    pub fn pack_database_key(&self, pack_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/pack-sqlite", pack_id)
    }

    pub fn capsule_key(&self, capsule_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/capsule", capsule_id)
    }

    pub fn catalog_key(&self, generation_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/catalog", generation_id)
    }

    pub fn snapshot_key(&self, snapshot_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/snapshot", snapshot_id)
    }

    pub fn cache_key(&self, content_id: Uuid) -> Zeroizing<[u8; 32]> {
        self.derive("glacierpack/v1/cache", content_id)
    }

    pub fn export_bundle(&self, passphrase: &str, kdf: KdfParams) -> Result<RecoveryBundle> {
        validate_kdf(&kdf)?;
        let mut salt = [0_u8; 32];
        let mut nonce = [0_u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let wrapping_key = derive_wrapping_key(passphrase, &salt, &kdf)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*wrapping_key)
            .map_err(|_| Error::Configuration("invalid wrapping key length".into()))?;
        let mut wrapped_master_key = self.master_key.to_vec();
        cipher
            .encrypt_in_place(
                XNonce::from_slice(&nonce),
                self.vault_id.as_bytes(),
                &mut wrapped_master_key,
            )
            .map_err(|_| Error::Authentication)?;
        Ok(RecoveryBundle {
            format_version: 1,
            vault_id: self.vault_id,
            kdf,
            salt,
            nonce,
            wrapped_master_key,
        })
    }

    pub fn from_bundle(bundle: &RecoveryBundle, passphrase: &str) -> Result<Self> {
        if bundle.format_version != 1 {
            return Err(Error::Unsupported(format!(
                "recovery bundle version {}",
                bundle.format_version
            )));
        }
        validate_kdf(&bundle.kdf)?;
        let wrapping_key = derive_wrapping_key(passphrase, &bundle.salt, &bundle.kdf)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*wrapping_key)
            .map_err(|_| Error::Configuration("invalid wrapping key length".into()))?;
        let mut master_key = bundle.wrapped_master_key.clone();
        cipher
            .decrypt_in_place(
                XNonce::from_slice(&bundle.nonce),
                bundle.vault_id.as_bytes(),
                &mut master_key,
            )
            .map_err(|_| Error::Authentication)?;
        if master_key.len() != 32 {
            master_key.zeroize();
            return Err(Error::InvalidPack(
                "invalid recovered master key length".into(),
            ));
        }
        let mut key = [0_u8; 32];
        key.copy_from_slice(&master_key);
        master_key.zeroize();
        Ok(Self::from_master(bundle.vault_id, key))
    }

    pub fn save_bundle(
        &self,
        path: &Path,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<RecoveryBundle> {
        let bundle = self.export_bundle(passphrase, kdf)?;
        let data = serde_json::to_vec_pretty(&bundle)?;
        write_private_new(path, &data)?;
        Ok(bundle)
    }

    pub fn load_bundle(path: &Path, passphrase: &str) -> Result<Self> {
        let data = fs::read(path).map_err(|e| Error::io(path, e))?;
        let bundle: RecoveryBundle = serde_json::from_slice(&data)?;
        Self::from_bundle(&bundle, passphrase)
    }
}

fn validate_kdf(params: &KdfParams) -> Result<()> {
    if !(8 * 1024..=1_048_576).contains(&params.memory_kib)
        || !(1..=32).contains(&params.iterations)
        || !(1..=64).contains(&params.parallelism)
    {
        return Err(Error::Configuration(
            "recovery KDF parameters are outside safe supported bounds".into(),
        ));
    }
    Ok(())
}

fn derive_wrapping_key(
    passphrase: &str,
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| Error::Configuration(format!("invalid Argon2id parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let passphrase = Zeroizing::new(passphrase.as_bytes().to_vec());
    let mut key = Zeroizing::new([0_u8; 32]);
    argon
        .hash_password_into(&passphrase, salt, &mut *key)
        .map_err(|e| Error::Configuration(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

pub fn write_private_new(path: &Path, data: &[u8]) -> Result<()> {
    if path.exists() {
        return Err(Error::UnsafeOperation(format!(
            "refusing to overwrite existing recovery material at {}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| Error::io(path, e))?;
    std::io::Write::write_all(&mut file, data).map_err(|e| Error::io(path, e))?;
    file.sync_all().map_err(|e| Error::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_bundle_round_trip_and_wrong_password() {
        let vault = Uuid::new_v4();
        let (keys, _) = Keyring::create(vault);
        let bundle = keys
            .export_bundle(
                "correct horse battery staple",
                KdfParams {
                    memory_kib: 8 * 1024,
                    iterations: 1,
                    parallelism: 1,
                },
            )
            .unwrap();
        let recovered = Keyring::from_bundle(&bundle, "correct horse battery staple").unwrap();
        let id = Uuid::new_v4();
        assert_eq!(*keys.record_key(id), *recovered.record_key(id));
        assert!(Keyring::from_bundle(&bundle, "wrong").is_err());
    }

    #[test]
    fn key_purposes_are_independent() {
        let (keys, _) = Keyring::create(Uuid::new_v4());
        let id = Uuid::new_v4();
        assert_ne!(*keys.record_key(id), *keys.pack_index_key(id));
        assert_ne!(*keys.capsule_key(id), *keys.catalog_key(id));
    }
}
