use aes::Aes128;
use aes::cipher::KeyInit;
use xts_mode::Xts128;

/// Nintendo/Switch NCA-style tweak function.
///
/// Nintendo encodes the XTS sector index in **big-endian** byte order, which
/// differs from the IEEE P1619 / standard XTS convention (little-endian).
/// Every Switch RE tool (hactool, nstool, NSC_BUILDER, nsz, ...) uses this
/// big-endian tweak for NCA header encryption.
///
/// ```text
/// sector = 0x12345678
///   tweak = [00 00 00 00 00 00 00 00 00 00 00 00 12 34 56 78]
/// ```
fn get_tweak_nintendo(sector_index: u128) -> [u8; 16] {
    sector_index.to_be_bytes()
}

/// Decrypts NCA-style AES-128-XTS data in place.
///
/// `sector_size` is typically 0x200 (512 bytes) for NCA headers. Sectors are
/// numbered starting at 0 from the beginning of the encrypted region.
pub fn aes_xts_decrypt(
    key1: &[u8; 16],
    key2: &[u8; 16],
    sector_size: usize,
    start_sector: u128,
    data: &mut [u8],
) {
    let cipher1 = Aes128::new(key1.into());
    let cipher2 = Aes128::new(key2.into());
    let xts: Xts128<Aes128> = Xts128::new(cipher1, cipher2);
    xts.decrypt_area(data, sector_size, start_sector, get_tweak_nintendo);
}

#[allow(dead_code)]
pub fn aes_xts_encrypt(
    key1: &[u8; 16],
    key2: &[u8; 16],
    sector_size: usize,
    start_sector: u128,
    data: &mut [u8],
) {
    let cipher1 = Aes128::new(key1.into());
    let cipher2 = Aes128::new(key2.into());
    let xts: Xts128<Aes128> = Xts128::new(cipher1, cipher2);
    xts.encrypt_area(data, sector_size, start_sector, get_tweak_nintendo);
}
