use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine};
use cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

pub const SALT: &[u8] = b"LanChat/v1";
pub const ITERATIONS: u32 = 100_000;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Keys {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl Keys {
    pub fn derive(passphrase: &str) -> Keys {
        let mut dk = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), SALT, ITERATIONS, &mut dk);
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        enc.copy_from_slice(&dk[..32]);
        mac.copy_from_slice(&dk[32..]);
        Keys { enc, mac }
    }

    /// True if both were derived from the same passphrase.
    pub fn same(&self, other: &Keys) -> bool {
        self.enc == other.enc && self.mac == other.mac
    }

    pub fn seal(&self, plaintext: &[u8]) -> String {
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        let ct = cbc::Encryptor::<Aes256>::new_from_slices(&self.enc, &iv)
            .expect("key/iv length")
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.mac).expect("hmac key");
        m.update(&iv);
        m.update(&ct);
        let tag = m.finalize().into_bytes();
        let mut out = Vec::with_capacity(16 + ct.len() + 32);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        STANDARD.encode(out)
    }

    pub fn open(&self, sealed: &str) -> Option<Vec<u8>> {
        let raw = STANDARD.decode(sealed.trim()).ok()?;
        if raw.len() < 64 || (raw.len() - 48) % 16 != 0 {
            return None;
        }
        let (iv, rest) = raw.split_at(16);
        let (ct, tag) = rest.split_at(rest.len() - 32);
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.mac).ok()?;
        m.update(iv);
        m.update(ct);
        m.verify_slice(tag).ok()?;
        cbc::Decryptor::<Aes256>::new_from_slices(&self.enc, iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_key() {
        let k = Keys::derive("correct horse");
        let s = k.seal("héllo".as_bytes());
        assert_eq!(k.open(&s).unwrap(), "héllo".as_bytes());
        assert!(Keys::derive("wrong").open(&s).is_none());
        let mut tampered = STANDARD.decode(&s).unwrap();
        tampered[20] ^= 1;
        assert!(k.open(&STANDARD.encode(tampered)).is_none());
    }

    #[test]
    fn pbkdf2_known_vector() {
        // Same value as Python hashlib.pbkdf2_hmac and .NET Rfc2898DeriveBytes(SHA256).
        let k = Keys::derive("test");
        let hex: String = k.enc[..8].iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "edb8b04aa72ef326");
    }
}
