use crate::{Error, Result};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const NONCE_LEN: usize = 24;
pub const AUTH_TAG_LEN: usize = 16;

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0_u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Configuration("invalid encryption key length".into()))?;
    let mut buffer = Vec::with_capacity(plaintext.len() + AUTH_TAG_LEN);
    buffer.extend_from_slice(plaintext);
    cipher
        .encrypt_in_place(XNonce::from_slice(nonce), aad, &mut buffer)
        .map_err(|_| Error::Other(anyhow::anyhow!("encryption failed")))?;
    Ok(buffer)
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < AUTH_TAG_LEN {
        return Err(Error::Authentication);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Configuration("invalid encryption key length".into()))?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(XNonce::from_slice(nonce), aad, &mut *buffer)
        .map_err(|_| Error::Authentication)?;
    Ok(buffer)
}

pub fn hash_reader(reader: &mut impl Read) -> std::io::Result<([u8; 32], u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 128 * 1024];
    let mut size = 0_u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        size = size.checked_add(count as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
        })?;
    }
    Ok((hasher.finalize().into(), size))
}

pub fn copy_and_hash(
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> std::io::Result<([u8; 32], u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 128 * 1024];
    let mut size = 0_u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        writer.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        size = size.checked_add(count as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")
        })?;
    }
    Ok((hasher.finalize().into(), size))
}

pub fn frame_nonce(base: &[u8; NONCE_LEN], frame_index: u32) -> [u8; NONCE_LEN] {
    let mut nonce = *base;
    let mut suffix = [0_u8; 8];
    suffix.copy_from_slice(&nonce[16..]);
    let mixed = u64::from_le_bytes(suffix) ^ u64::from(frame_index);
    nonce[16..].copy_from_slice(&mixed.to_le_bytes());
    nonce
}

pub fn frame_aad(record_aad: &[u8], frame_index: u32, plaintext_len: u32, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(record_aad.len() + 9);
    aad.extend_from_slice(record_aad);
    aad.extend_from_slice(&frame_index.to_le_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad.push(u8::from(last));
    aad
}
