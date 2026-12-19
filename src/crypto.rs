#![allow(dead_code)] // Wired into NearbyConnection in Step 3.

//! Cryptographic primitives used by Quick Share.
//!
//! QuickDrop's macOS implementation uses CryptoKit/CommonCrypto for the UKEY2
//! key schedule and SecureMessage transport, and SwiftECC for its P-256
//! identity. This module reproduces those operations with RustCrypto. In
//! particular:
//!
//! * UKEY2's ECDH shared X coordinate is hashed with SHA-256.
//! * HKDF always uses SHA-256.
//! * Identity signatures are ASN.1 DER-encoded ECDSA over SHA-256.
//! * SecureMessage uses AES-256-CBC with PKCS#7 and HMAC-SHA256.

use aes::Aes256;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, FieldBytes, PublicKey, SecretKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;

use crate::error::{NearbyError, Result};
use crate::proto::securemessage::{EcP256PublicKey, GenericPublicKey, PublicKeyType};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const P256_KEY_LEN: usize = 32;

/// URL-safe base64 without padding, matching `Data.urlSafeBase64EncodedString`.
pub fn url_safe_base64_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode QuickDrop's URL-safe base64. The Swift helper also accepts standard
/// base64, missing padding, and silently ignores unknown characters.
pub fn url_safe_base64_decode(value: &str) -> Option<Vec<u8>> {
    let mut normalized = String::with_capacity(value.len() + 3);
    for ch in value.chars() {
        match ch {
            '-' => normalized.push('+'),
            '_' => normalized.push('/'),
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' | '=' => normalized.push(ch),
            _ => {}
        }
    }
    while !normalized.len().is_multiple_of(4) {
        normalized.push('=');
    }
    STANDARD.decode(normalized.as_bytes()).ok()
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn hex_decode(value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut chars = value.chars();
    while let Some(high) = chars.next() {
        let low = chars.next()?;
        let high = high.to_digit(16)? as u8;
        let low = low.to_digit(16)? as u8;
        out.push((high << 4) | low);
    }
    Some(out)
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// HKDF-SHA256 as used by UKEY2 and the SecureMessage key schedule.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = vec![0u8; len];
    hkdf.expand(info, &mut out)
        .expect("HKDF output length is within the SHA-256 limit");
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn verify_hmac_sha256(key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(signature).is_ok()
}

pub fn aes_256_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| NearbyError::crypto("AES-256 key must be 32 bytes"))?;
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| NearbyError::crypto("AES-CBC IV must be 16 bytes"))?;
    Ok(Aes256CbcEnc::new(&key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

pub fn aes_256_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| NearbyError::crypto("AES-256 key must be 32 bytes"))?;
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| NearbyError::crypto("AES-CBC IV must be 16 bytes"))?;
    Aes256CbcDec::new(&key.into(), &iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| NearbyError::crypto("invalid AES-CBC padding"))
}

pub fn generate_p256_signing_key() -> SigningKey {
    SigningKey::random(&mut OsRng)
}

pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey> {
    let field = FieldBytes::from_slice(bytes);
    SigningKey::from_bytes(field).map_err(|_| NearbyError::crypto("invalid P-256 private key"))
}

pub fn verifying_key(signing_key: &SigningKey) -> VerifyingKey {
    *signing_key.verifying_key()
}

/// Sign the UKEY2 authentication key. SwiftECC signs SHA-256(msg) and emits
/// ASN.1 DER, which is also the default for RustCrypto's P-256 implementation.
pub fn sign_der(signing_key: &SigningKey, message: &[u8]) -> Vec<u8> {
    let signature: Signature = signing_key.sign(message);
    signature.to_der().as_bytes().to_vec()
}

pub fn verify_der(verifying_key: &VerifyingKey, message: &[u8], der: &[u8]) -> bool {
    let Ok(signature) = Signature::from_der(der) else {
        return false;
    };
    verifying_key.verify(message, &signature).is_ok()
}

pub fn private_key_bytes(signing_key: &SigningKey) -> [u8; 32] {
    let bytes = signing_key.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

pub fn public_key_generic(verifying_key: &VerifyingKey) -> GenericPublicKey {
    let point = verifying_key.to_encoded_point(false);
    let x = point.x().expect("uncompressed point has x");
    let y = point.y().expect("uncompressed point has y");
    GenericPublicKey {
        r#type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey {
            x: signed_minimal_bytes(x),
            y: signed_minimal_bytes(y),
        }),
        rsa2048_public_key: None,
        dh2048_public_key: None,
    }
}

/// BigInt's `asSignedBytes`: minimal big-endian two's complement. A positive
/// value whose top bit is set gets a leading zero byte.
pub fn signed_minimal_bytes(magnitude: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < magnitude.len() && magnitude[start] == 0 {
        start += 1;
    }
    let trimmed = &magnitude[start..];
    if trimmed.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut out = Vec::with_capacity(trimmed.len() + 1);
        out.push(0);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

/// QuickDrop pads/truncates coordinates to the fixed 32-byte P-256 field
/// width before constructing a point (`ensureLength(length: 32)`).
pub fn normalize_coordinate(value: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if value.len() >= 32 {
        out.copy_from_slice(&value[value.len() - 32..]);
    } else {
        out[32 - value.len()..].copy_from_slice(value);
    }
    out
}

pub fn parse_public_key_generic(generic: &GenericPublicKey) -> Result<VerifyingKey> {
    if generic.r#type != PublicKeyType::EcP256 as i32 {
        return Err(NearbyError::crypto("unsupported public key type"));
    }
    let ec = generic
        .ec_p256_public_key
        .as_ref()
        .ok_or(NearbyError::RequiredFieldMissing(
            "genericPublicKey.ecP256PublicKey",
        ))?;
    let x = normalize_coordinate(&ec.x);
    let y = normalize_coordinate(&ec.y);
    let point = EncodedPoint::from_affine_coordinates(
        FieldBytes::from_slice(&x),
        FieldBytes::from_slice(&y),
        false,
    );
    VerifyingKey::from_encoded_point(&point)
        .map_err(|_| NearbyError::crypto("invalid P-256 public key point"))
}

pub fn parse_public_key_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
    use prost::Message;
    let generic = GenericPublicKey::decode(bytes)
        .map_err(|_| NearbyError::crypto("invalid GenericPublicKey"))?;
    parse_public_key_generic(&generic)
}

pub fn public_key_id(generic: &GenericPublicKey) -> Option<[u8; 6]> {
    use prost::Message;
    let data = generic.encode_to_vec();
    let digest = sha256(&data);
    let mut id = [0u8; 6];
    id.copy_from_slice(&digest[..6]);
    Some(id)
}

pub fn verifying_key_id(verifying_key: &VerifyingKey) -> [u8; 6] {
    let generic = public_key_generic(verifying_key);
    public_key_id(&generic).expect("protobuf encoding cannot fail for this key")
}

/// An ephemeral ECDH secret plus its encoded public key.
pub struct EphemeralEcdh {
    secret: p256::ecdh::EphemeralSecret,
    public: PublicKey,
}

impl EphemeralEcdh {
    pub fn generate() -> Self {
        let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_generic(&self) -> GenericPublicKey {
        let point = self.public.to_encoded_point(false);
        let x = point.x().expect("uncompressed point has x");
        let y = point.y().expect("uncompressed point has y");
        GenericPublicKey {
            r#type: PublicKeyType::EcP256 as i32,
            ec_p256_public_key: Some(EcP256PublicKey {
                x: signed_minimal_bytes(x),
                y: signed_minimal_bytes(y),
            }),
            rsa2048_public_key: None,
            dh2048_public_key: None,
        }
    }

    pub fn diffie_hellman(self, peer: &VerifyingKey) -> Result<[u8; 32]> {
        let peer_point = peer.to_encoded_point(false);
        let peer_public = Option::<PublicKey>::from(PublicKey::from_encoded_point(&peer_point))
            .ok_or_else(|| NearbyError::crypto("invalid ECDH peer key"))?;
        let shared = self.secret.diffie_hellman(&peer_public);
        let bytes = shared.raw_secret_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Ok(out)
    }
}

/// Parse a P-256 private scalar stored by the app. The Swift app stores
/// BigInt's signed representation, which may include a leading zero.
pub fn signing_key_from_signed_bytes(bytes: &[u8]) -> Result<SigningKey> {
    let normalized = normalize_coordinate(bytes);
    let secret = SecretKey::from_slice(&normalized)
        .map_err(|_| NearbyError::crypto("invalid P-256 private scalar"))?;
    Ok(SigningKey::from(secret))
}

/// Derive the X9.63 shared secret for an ephemeral secret and peer key.
pub fn ecdh_shared_x(secret: &p256::ecdh::EphemeralSecret, peer: &PublicKey) -> [u8; 32] {
    let shared = secret.diffie_hellman(peer);
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

pub fn cached_sha256_d2d_salt() -> &'static [u8; 32] {
    static SALT: OnceLock<[u8; 32]> = OnceLock::new();
    SALT.get_or_init(|| sha256(b"D2D"))
}

pub fn cached_sha256_secure_message_salt() -> &'static [u8; 32] {
    static SALT: OnceLock<[u8; 32]> = OnceLock::new();
    SALT.get_or_init(|| sha256(b"SecureMessage"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn base64_round_trip_matches_quickdrop_alphabet() {
        let data = vec![0xfb, 0xff, 0x00, 0x01];
        let encoded = url_safe_base64_encode(&data);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert_eq!(url_safe_base64_decode(&encoded).unwrap(), data);
    }

    #[test]
    fn signed_bytes_are_minimal_twos_complement() {
        assert_eq!(
            signed_minimal_bytes(&[0x7f, 0xff, 0xff]),
            vec![0x7f, 0xff, 0xff]
        );
        assert_eq!(
            signed_minimal_bytes(&[0x80, 0x00, 0x00]),
            vec![0x00, 0x80, 0x00, 0x00]
        );
        assert_eq!(signed_minimal_bytes(&[0, 0, 1]), vec![1]);
        assert_eq!(signed_minimal_bytes(&[0, 0, 0]), vec![0]);
    }

    #[test]
    fn p256_sign_verify_and_der_round_trip() {
        let key = generate_p256_signing_key();
        let public = verifying_key(&key);
        let message = b"ukey2 auth key";
        let der = sign_der(&key, message);
        assert!(verify_der(&public, message, &der));
        assert!(!verify_der(&public, b"different", &der));
    }

    #[test]
    fn generic_public_key_round_trip_and_id() {
        let key = generate_p256_signing_key();
        let public = verifying_key(&key);
        let generic = public_key_generic(&public);
        let encoded = generic.encode_to_vec();
        let parsed = parse_public_key_bytes(&encoded).unwrap();
        assert_eq!(parsed, public);
        let id = public_key_id(&generic).unwrap();
        assert_eq!(id, verifying_key_id(&public));
    }

    #[test]
    fn aes_cbc_round_trip_and_bad_padding_rejected() {
        let key = random_array::<32>();
        let iv = random_array::<16>();
        let plaintext = b"quickdrop secure message body";
        let ciphertext = aes_256_cbc_encrypt(&key, &iv, plaintext).unwrap();
        assert_ne!(ciphertext, plaintext);
        assert_eq!(
            aes_256_cbc_decrypt(&key, &iv, &ciphertext).unwrap(),
            plaintext
        );
        assert!(aes_256_cbc_decrypt(&key, &iv, &ciphertext[..16]).is_err());
    }

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        let ikm = [0x0b; 22];
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let out = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            hex_encode(&out),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
