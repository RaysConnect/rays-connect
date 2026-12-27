use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Two-layer obfuscation applied to every ICMP frame payload:
///
/// **Layer 1 — Dynamic padding**
///   1–63 random bytes are prepended to each frame before encryption.
///   This randomises the ciphertext length so that packet-size fingerprinting
///   cannot reveal the type or content of the tunnelled data.
///
/// **Layer 2 — ChaCha20-Poly1305 AEAD encryption**
///   Industry-standard authenticated encryption.  Each frame gets its own
///   random 96-bit nonce so that the same plaintext always produces different
///   ciphertext.  The 128-bit Poly1305 authentication tag prevents
///   any tampering from going undetected.
///
/// On-wire layout of an encrypted ICMP payload (after the 5-byte magic/marker
/// that `protocol.rs` already writes):
///
/// ```text
/// ┌─────────────────────┬───────────────────────────────────────────────────────┐
/// │  12-byte nonce      │  ChaCha20-Poly1305 ciphertext  +  16-byte auth tag   │
/// └─────────────────────┴───────────────────────────────────────────────────────┘
/// ```
///
/// The plaintext that is encrypted is:
///
/// ```text
/// ┌──────────────────┬────────────────────────────┬────────────────────────┐
/// │  1-byte pad_len  │  pad_len random bytes      │  original frame bytes  │
/// └──────────────────┴────────────────────────────┴────────────────────────┘
/// ```
pub struct EncryptionLayer {
    cipher: ChaCha20Poly1305,
}

impl EncryptionLayer {
    /// Derive a 32-byte key from `passphrase` (via SHA-256) and construct the cipher.
    ///
    /// Both the server and the client must be started with the same passphrase.
    pub fn new(passphrase: &str) -> Self {
        let key_bytes = Sha256::digest(passphrase.as_bytes());
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key_bytes).expect("SHA-256 always produces 32 bytes");
        Self { cipher }
    }

    /// Encrypt `frame_bytes` with dynamic padding and a fresh random nonce.
    ///
    /// Returns: `[12-byte nonce] || [ciphertext + 16-byte Poly1305 tag]`.
    pub fn encrypt(&self, frame_bytes: &[u8]) -> Vec<u8> {
        let mut rng = rand::thread_rng();

        // Layer 1: 1–63 random padding bytes
        let pad_len = (rng.next_u32() as u8 % 63) + 1;
        let mut pad = vec![0u8; pad_len as usize];
        rng.fill_bytes(&mut pad);

        // Plaintext = [pad_len (1 byte)] ++ [padding] ++ [frame_bytes]
        let mut plaintext = Vec::with_capacity(1 + pad.len() + frame_bytes.len());
        plaintext.push(pad_len);
        plaintext.extend_from_slice(&pad);
        plaintext.extend_from_slice(frame_bytes);

        // Layer 2: per-frame random nonce + ChaCha20-Poly1305
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext.as_ref())
            .expect("ChaCha20-Poly1305 encryption is infallible");

        // Output = nonce ++ ciphertext (ciphertext already contains the 16-byte auth tag)
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// Decrypt and authenticate an encrypted frame payload.
    ///
    /// `data` must be exactly what `encrypt` produced:
    /// `[12-byte nonce] || [ciphertext + 16-byte auth tag]`.
    ///
    /// Returns the original frame bytes, or an error if the authentication
    /// tag is invalid (wrong key or corrupted/replayed packet).
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        // Minimum valid size: 12 (nonce) + 16 (tag) + 2 (1-byte pad_len + ≥1 data byte)
        if data.len() < 30 {
            return Err(anyhow!(
                "encrypted payload too short ({} bytes, minimum 30)",
                data.len()
            ));
        }

        let nonce = Nonce::from_slice(&data[..12]);
        let plaintext = self
            .cipher
            .decrypt(nonce, &data[12..])
            .map_err(|_| anyhow!("authentication failed — wrong key or corrupted packet"))?;

        // Strip padding
        let pad_len = plaintext[0] as usize;
        let data_start = 1 + pad_len;
        if data_start > plaintext.len() {
            return Err(anyhow!(
                "invalid padding length {} (decrypted payload is {} bytes)",
                pad_len,
                plaintext.len()
            ));
        }

        Ok(plaintext[data_start..].to_vec())
    }

    /// Encrypt with deterministic padding so the on-wire blob is exactly `target_wire_len` bytes.
    /// Used only for path MTU probes (normal DATA traffic keeps random padding).
    ///
    /// Uses `pad_len = 0` and zero-fills after the frame so large probes do not rely on
    /// a single-byte pad length (max 255), which would truncate for MTU-sized packets.
    pub fn encrypt_fixed_wire(
        &self,
        frame_bytes: &[u8],
        target_wire_len: usize,
    ) -> Result<Vec<u8>> {
        const NONCE_LEN: usize = 12;
        const TAG_LEN: usize = 16;
        let min_wire = NONCE_LEN + TAG_LEN + 2;
        if target_wire_len < min_wire {
            return Err(anyhow!(
                "target wire {} too small (minimum {})",
                target_wire_len,
                min_wire
            ));
        }
        let inner_plain_len = target_wire_len - NONCE_LEN - TAG_LEN;
        if inner_plain_len < 1 + frame_bytes.len() {
            return Err(anyhow!(
                "target wire {} too small for frame ({} bytes)",
                target_wire_len,
                frame_bytes.len()
            ));
        }

        let mut plaintext = Vec::with_capacity(inner_plain_len);
        plaintext.push(0); // pad_len = 0; extend frame with trailing zeros instead
        plaintext.extend_from_slice(frame_bytes);
        plaintext.resize(inner_plain_len, 0);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext.as_ref())
            .expect("ChaCha20-Poly1305 encryption is infallible");

        debug_assert_eq!(NONCE_LEN + ciphertext.len(), target_wire_len);

        let mut out = Vec::with_capacity(target_wire_len);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

/// Pad a plaintext tunnel blob to an exact ICMP payload size (unencrypted probes).
pub fn pad_plaintext_wire(mut blob: Vec<u8>, target_wire_len: usize) -> Result<Vec<u8>> {
    if blob.len() > target_wire_len {
        return Err(anyhow!(
            "plaintext frame {} exceeds target wire {}",
            blob.len(),
            target_wire_len
        ));
    }
    blob.resize(target_wire_len, 0);
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_fixed_wire_roundtrip_at_mtu_probe_size() {
        let crypto = EncryptionLayer::new("test-key");
        let frame = b"INFR\x01fake-path-probe-frame-padding-test";
        let wire_len = 548; // MTU 576
        let encrypted = crypto.encrypt_fixed_wire(frame, wire_len).expect("encrypt");
        assert_eq!(encrypted.len(), wire_len);
        let decrypted = crypto.decrypt(&encrypted).expect("decrypt");
        assert_eq!(&decrypted[..frame.len()], frame);
    }
}
