use aes::Aes128;
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

#[allow(dead_code)]
type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// Decrypts (or encrypts) data in-place using AES-128-CTR.
///
/// The Switch uses a 64-bit prefix (usually from the NCA section header) as
/// the upper half of the 128-bit IV. The lower half is the block counter,
/// computed as `offset_in_section >> 4`.
#[allow(dead_code)]
pub fn aes_ctr_crypt(
    key: &[u8; 16],
    nonce_prefix: &[u8; 8],
    offset_in_section: u64,
    data: &mut [u8],
) {
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(nonce_prefix);
    let block_counter = offset_in_section >> 4;
    iv[8..].copy_from_slice(&block_counter.to_be_bytes());

    let mut cipher = Aes128Ctr::new(key.into(), &iv.into());
    let byte_skew = (offset_in_section & 0xF) as u32;
    if byte_skew != 0 {
        cipher.seek(byte_skew);
    }
    cipher.apply_keystream(data);
}
