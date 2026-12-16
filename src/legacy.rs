use ::hmac::{Hmac, Mac};
use aes::{Aes128, Aes256};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::relay::{Auth, Cipher};

type Outcome<T> = Result<T, String>;

fn expand<const N: usize>(sign: impl Fn(&[u8]) -> Vec<u8>, seed: &[u8]) -> Zeroizing<[u8; N]> {
    let mut output = Zeroizing::new([0; N]);
    let mut a = Zeroizing::new(sign(seed));
    let mut offset = 0;
    while offset < N {
        let mut input = Zeroizing::new(a.to_vec());
        input.extend_from_slice(seed);
        let value = Zeroizing::new(sign(&input));
        let length = value.len().min(N - offset);
        output[offset..offset + length].copy_from_slice(&value[..length]);
        offset += length;
        *a = sign(&a);
    }
    output
}

fn prf<const N: usize>(secret: &[u8], seed: &[u8]) -> Zeroizing<[u8; N]> {
    let half = secret.len().div_ceil(2);
    let mut left = expand::<N>(
        |input| {
            let mut mac = Hmac::<md5::Md5>::new_from_slice(&secret[..half])
                .expect("HMAC accepts arbitrary keys");
            mac.update(input);
            mac.finalize().into_bytes().to_vec()
        },
        seed,
    );
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret[secret.len() - half..],
    );
    let right = expand::<N>(|input| hmac::sign(&key, input).as_ref().to_vec(), seed);
    for (byte, other) in left.iter_mut().zip(right.iter()) {
        *byte ^= other;
    }
    left
}

pub fn keys(
    client: &[u8; 112],
    server: &[u8; 64],
    client_session: &[u8; 8],
    server_session: &[u8; 8],
) -> Zeroizing<[u8; 256]> {
    let mut seed = Zeroizing::new(b"OpenVPN master secret".to_vec());
    seed.extend_from_slice(&client[48..80]);
    seed.extend_from_slice(&server[..32]);
    let master = prf::<48>(&client[..48], &seed);
    let mut seed = Zeroizing::new(b"OpenVPN key expansion".to_vec());
    seed.extend_from_slice(&client[80..]);
    seed.extend_from_slice(&server[32..]);
    seed.extend_from_slice(client_session);
    seed.extend_from_slice(server_session);
    prf(&master[..], &seed)
}

pub struct CbcKey {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    mac: hmac::Key,
    tag_length: usize,
}

impl CbcKey {
    pub fn new(cipher: Cipher, auth: Auth, material: &[u8]) -> Self {
        let size = if cipher == Cipher::Aes128Cbc { 16 } else { 32 };
        let (algorithm, tag_length) = match auth {
            Auth::Sha1 => (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20),
            Auth::Sha256 => (hmac::HMAC_SHA256, 32),
            Auth::Sha512 => (hmac::HMAC_SHA512, 64),
        };
        Self {
            cipher,
            key: Zeroizing::new(material[..size].to_vec()),
            mac: hmac::Key::new(algorithm, &material[64..64 + tag_length]),
            tag_length,
        }
    }

    pub fn seal(&self, sequence: u32, payload: &[u8]) -> Outcome<Vec<u8>> {
        let mut iv = [0; 16];
        SystemRandom::new()
            .fill(&mut iv)
            .map_err(|_| "Could not generate the packet IV.")?;
        let len = payload.len() + 4;
        let mut buffer = Zeroizing::new(vec![0; len + 16]);
        buffer[..4].copy_from_slice(&sequence.to_be_bytes());
        buffer[4..len].copy_from_slice(payload);
        let encrypted = match self.cipher {
            Cipher::Aes128Cbc => cbc::Encryptor::<Aes128>::new_from_slices(&self.key, &iv)
                .expect("AES-128 key")
                .encrypt_padded_mut::<Pkcs7>(&mut buffer, len),
            Cipher::Aes256Cbc => cbc::Encryptor::<Aes256>::new_from_slices(&self.key, &iv)
                .expect("AES-256 key")
                .encrypt_padded_mut::<Pkcs7>(&mut buffer, len),
            _ => unreachable!("CBC keys have a CBC cipher"),
        }
        .map_err(|_| "Could not encrypt the tunnel packet.")?;
        let mut message = Vec::with_capacity(self.tag_length + iv.len() + encrypted.len());
        message.extend_from_slice(&iv);
        message.extend_from_slice(encrypted);
        let tag = hmac::sign(&self.mac, &message);
        let mut packet = tag.as_ref().to_vec();
        packet.extend_from_slice(&message);
        Ok(packet)
    }

    pub fn open(&self, packet: &[u8]) -> Outcome<(u32, Vec<u8>)> {
        if packet.len() < self.tag_length + 32 {
            return Err("The relay sent a truncated authenticated packet.".into());
        }
        let (tag, authenticated) = packet.split_at(self.tag_length);
        hmac::verify(&self.mac, authenticated, tag)
            .map_err(|_| "A tunnel packet failed authentication.")?;
        let (iv, ciphertext) = authenticated.split_at(16);
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plaintext = match self.cipher {
            Cipher::Aes128Cbc => cbc::Decryptor::<Aes128>::new_from_slices(&self.key, iv)
                .expect("AES-128 key")
                .decrypt_padded_mut::<Pkcs7>(&mut buffer),
            Cipher::Aes256Cbc => cbc::Decryptor::<Aes256>::new_from_slices(&self.key, iv)
                .expect("AES-256 key")
                .decrypt_padded_mut::<Pkcs7>(&mut buffer),
            _ => unreachable!("CBC keys have a CBC cipher"),
        }
        .map_err(|_| "Invalid authenticated tunnel packet.")?;
        let id = plaintext.get(..4).ok_or("Missing tunnel packet counter.")?;
        Ok((
            u32::from_be_bytes(id.try_into().expect("four bytes")),
            plaintext[4..].to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_cbc_before_decryption() {
        let key = CbcKey::new(Cipher::Aes128Cbc, Auth::Sha1, &[8; 128]);
        let mut packet = key.seal(21, b"test datagram").unwrap();
        assert_eq!(key.open(&packet).unwrap(), (21, b"test datagram".to_vec()));
        packet[24] ^= 1;
        assert!(key.open(&packet).is_err());
    }

    #[test]
    fn rfc_2246_prf_matches_independent_fixture() {
        let value = prf::<16>(b"secret", b"labelseed");
        assert_eq!(
            *value,
            [
                0xb5, 0xba, 0xf4, 0x72, 0x2b, 0x91, 0x85, 0x1a, 0x88, 0x16, 0xd2, 0x2e, 0xbd, 0x8c,
                0x1d, 0x8c
            ]
        );
    }
}
