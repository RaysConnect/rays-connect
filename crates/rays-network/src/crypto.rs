use anyhow::{ensure, Result};
use snow::{Builder, HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;
const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"Rays Connect v1";
pub fn keypair() -> Result<(String, String)> {
    let keys = Builder::new(PATTERN.parse()?).generate_keypair()?;
    let private = Zeroizing::new(keys.private);
    Ok((hex::encode(&*private), hex::encode(keys.public)))
}
pub fn client_handshake(private: &str, public: &str) -> Result<HandshakeState> {
    let secret = Zeroizing::new(hex::decode(private)?);
    let remote = hex::decode(public)?;
    Ok(Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(&secret)?
        .remote_public_key(&remote)?
        .build_initiator()?)
}
pub fn server_handshake(private: &[u8]) -> Result<HandshakeState> {
    Ok(Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(private)?
        .build_responder()?)
}
pub struct Cipher {
    state: Option<StatelessTransportState>,
    send: u64,
    recv: u64,
}
impl Cipher {
    pub fn new(state: StatelessTransportState) -> Self {
        Self {
            state: Some(state),
            send: 0,
            recv: 0,
        }
    }
    // Only used for logical streams inside an already authenticated, encrypted carrier.
    pub(crate) fn multiplexed() -> Self {
        Self {
            state: None,
            send: 0,
            recv: 0,
        }
    }
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let Some(state) = &self.state else {
            return Ok(data.to_vec());
        };
        ensure!(data.len() <= 60_000, "record too large");
        ensure!(self.send < u64::MAX - 1, "nonce exhausted");
        let mut out = vec![0; data.len() + 24];
        out[..8].copy_from_slice(&self.send.to_be_bytes());
        let n = state.write_message(self.send, data, &mut out[8..])?;
        self.send += 1;
        out.truncate(n + 8);
        Ok(out)
    }
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let Some(state) = &self.state else {
            return Ok(data.to_vec());
        };
        ensure!((24..=60_024).contains(&data.len()), "invalid record size");
        let nonce = u64::from_be_bytes(data[..8].try_into()?);
        ensure!(
            nonce == self.recv,
            "replayed or out-of-order carrier record"
        );
        let mut out = vec![0; data.len()];
        let n = state.read_message(nonce, &data[8..], &mut out)?;
        self.recv = self
            .recv
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("nonce exhausted"))?;
        out.truncate(n);
        Ok(out)
    }
}

pub fn public_key(private: &[u8]) -> Result<String> {
    let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private)?);
    Ok(hex::encode(
        x25519_dalek::PublicKey::from(&secret).as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_records_reject_replay_and_wrong_pin() -> Result<()> {
        let (s, sp) = keypair()?;
        let (c, _) = keypair()?;
        let mut ch = client_handshake(&c, &sp)?;
        let mut sh = server_handshake(&hex::decode(&s)?)?;
        let mut b = [0; 256];
        let n = ch.write_message(&[], &mut b)?;
        sh.read_message(&b[..n], &mut [0; 256])?;
        let n = sh.write_message(&[], &mut b)?;
        ch.read_message(&b[..n], &mut [0; 256])?;
        let mut a = Cipher::new(ch.into_stateless_transport_mode()?);
        let mut z = Cipher::new(sh.into_stateless_transport_mode()?);
        let encrypted = a.encrypt(b"private")?;
        assert_eq!(z.decrypt(&encrypted)?, b"private");
        assert!(z.decrypt(&encrypted).is_err());
        let (_, wrong) = keypair()?;
        let mut wrongch = client_handshake(&c, &wrong)?;
        let n = wrongch.write_message(&[], &mut b)?;
        let mut sh = server_handshake(&hex::decode(&s)?)?;
        assert!(sh.read_message(&b[..n], &mut [0; 256]).is_err());
        Ok(())
    }
}
