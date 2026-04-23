//! Public-key moduli used to verify NCA header signatures.
//!
//! These are Nintendo's public RSA-2048 verification keys for NCA headers.
//! Every NCA header is signed with the matching private key Nintendo holds;
//! the public side (below) is well-known public data, reproduced from every
//! Switch RE tool (hactool, nstool, NSC_BUILDER, nsz, hacPack, ...).
//!
//! Publishing public verification keys is not a circumvention: it's the
//! exact same pattern as Linux distros publishing their package signing
//! public key. The private key is what's secret, and we do not have and do
//! not want that.
//!
//! Selection: NCA header byte `sig_key_generation` (offset 0x221 in the
//! decrypted header) selects between `_00` and `_01`. `_01` is the newer
//! (post-Switch-9.0.0) rollover. "prod" vs "dev" is for Nintendo's retail
//! vs development console firmware; consumers almost always want prod.

const fn hex_byte(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

const fn hex_str_to_256_bytes(s: &[u8]) -> [u8; 256] {
    assert!(s.len() == 512, "expected 512 hex chars for 256-byte modulus");
    let mut out = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = hex_byte(s[i * 2]) * 16 + hex_byte(s[i * 2 + 1]);
        i += 1;
    }
    out
}

// ---- Production (retail) moduli -------------------------------------------

pub const NCA_HDR_FIXED_KEY_MODULUS_00_PROD: [u8; 256] = hex_str_to_256_bytes(
    b"bfbe406cf4a780e9f07d0c99611d772f96bc4b9e58381b03abb175499f2b4d58\
      34b005a37522be1a3f0373ac7068d116b904465eb707912f078b26def60007b2\
      b451f80d0a5e58adebbc9ad649b964efa782b5cf6d7013b00f85f6a908aa4d67\
      6687fa89ff7590181e6b3de98a68c92604d980ce3f5e92ce01ff063bf2c1a90c\
      ce026f16bc92420a4164cd52b6344daec02edea4df27683cc1a060ad43f3fc86\
      c13e6c46f77c299ffafdf0e3ce64e735f2f656566f6df1e242b08340a5c3202b\
      cc9aaecaed4d7030a8701c70fd1363290279ead2a7af3528321c7be62f1aaa40\
      7e328c2742fe8278ec0debe6834b6d8104401a9e9a67f67229fa04f09de4f403",
);

pub const NCA_HDR_FIXED_KEY_MODULUS_01_PROD: [u8; 256] = hex_str_to_256_bytes(
    b"ade3e1fa0435e5b6dd49ea8929b1ffb643dfca96a04a13df43d9949796436548\
      705833a27d357b96745e0b5c32181424c258b36c227aa1b7cb90a7a3f97d4516\
      a5c8ed8fad395e9e4b51687df80c35c63f91ae44a592300d46f840ffd0ff06d2\
      1c7f9618dcb71d663ed173bc158a2f94f300c183f1cdd78188abdf8cef97dd1b\
      175f58f69ae9e8c22f3815f52107f837905d2e024024150d25b7265d09cc4cf4\
      f21b94705a9eeeed7777d45199f5dc761ee36c8cd112d457d1b683e4e4fedae9\
      b43b33e5378adfb57f89f19b9eb015b23afeea61845b7d4b23120b8312f2226b\
      b922964b260b635e965752a3676422cad0563e74b5981f0df8b334e698685aad",
);

// ---- Development moduli (rarely needed) -----------------------------------

#[allow(dead_code)]
pub const NCA_HDR_FIXED_KEY_MODULUS_00_DEV: [u8; 256] = hex_str_to_256_bytes(
    b"d8f118ef32724ca7474cb9eab304a8a4ac99080804bf6857b843942bc7b96649\
      85e58a9bc1009a6a8dd0efceff86c85c5de9537b192aa8c022d1f3220a50f22b\
      65051b9eec61b563a36f3bba633a53f4492fcf03ccd750821b294f08de1b6d47\
      4fa8b66a26a0833f1aaf838f0e173ffe441c56942e49838303e9b6add5dee32d\
      a1d966205d1f5e965d5b550dd4b4776eae1b69f3a6610e51623928637576bfb0\
      d222ef98250205c0d76a062ca5d85a9d7aa421559ff93ebf16f607c2b96e879e\
      b51cbe97fa827eed30d4663fded81b4b15d9fb2f50f09d1d524c1c4d8dae851e\
      ea7f86f30b7b8781982380634f2fb062cc6ed24613652bd6443359b58fb94aa9",
);

#[allow(dead_code)]
pub const NCA_HDR_FIXED_KEY_MODULUS_01_DEV: [u8; 256] = hex_str_to_256_bytes(
    b"9abc88bd0abed70c9b427565385ed101cd12aeeae94bdbb45e361096da3d2e66\
      d399138abe6741c893d93e42ce34ce96fa0b23cc2cdf073f3b244b12673a2936\
      a3aa06f065a585bafd12ecf16067f08fd35b011b1e84a35c6536f9237ef32638\
      6498bae419914c02cfc96d86ec1d4169dd56ea5ca32a58b439cc4031fdfb4274\
      f8ecea00f0d928eafa2d00e14353c632f4a207d45fd4cbaccaffdf84d286143c\
      de2275a573ff68074af97c2cccde45b6548290361f2c5196c50a535bf08b4aaa\
      3b689719171f01b8edb99a5e08c5201e6a09f0e973a3be100602e9fb85fa5f01\
      ac60e0ed7db949a89e987d914005cff91afc4022a8965bb0dc7af5b7e9914c49",
);

pub fn modulus_for_sig_key_gen(sig_key_gen: u8) -> &'static [u8; 256] {
    if sig_key_gen == 0 {
        &NCA_HDR_FIXED_KEY_MODULUS_00_PROD
    } else {
        &NCA_HDR_FIXED_KEY_MODULUS_01_PROD
    }
}
