use rsa::pss::Pss;
use rsa::{BigUint, RsaPublicKey};
use sha2::{Digest, Sha256};

/// RSA-2048 public exponent (F4) as big-endian bytes. Used for all Switch
/// signature checks; the exponent is fixed across the platform.
const PUB_EXPONENT: u32 = 0x10001;

/// Returns true if the RSA-2048-PSS-SHA256 signature is valid for the given
/// raw message bytes. Message is hashed with SHA-256 internally.
pub fn verify_rsa_pss_sha256(
    modulus_be: &[u8],
    signature_be: &[u8; 0x100],
    message: &[u8],
) -> bool {
    let n = BigUint::from_bytes_be(modulus_be);
    let e = BigUint::from(PUB_EXPONENT);
    let pk = match RsaPublicKey::new(n, e) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let hashed = Sha256::digest(message);
    let scheme = Pss::new::<Sha256>();
    pk.verify(scheme, &hashed, signature_be).is_ok()
}
