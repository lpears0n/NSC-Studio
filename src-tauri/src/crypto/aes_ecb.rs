use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};

pub fn aes_ecb_decrypt_block(key: &[u8], input: &[u8], output: &mut [u8]) {
    assert_eq!(key.len(), 16);
    assert_eq!(input.len(), 16);
    assert_eq!(output.len(), 16);
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = *GenericArray::from_slice(input);
    cipher.decrypt_block(&mut block);
    output.copy_from_slice(&block);
}

pub fn aes_ecb_encrypt_block(key: &[u8], input: &[u8], output: &mut [u8]) {
    assert_eq!(key.len(), 16);
    assert_eq!(input.len(), 16);
    assert_eq!(output.len(), 16);
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = *GenericArray::from_slice(input);
    cipher.encrypt_block(&mut block);
    output.copy_from_slice(&block);
}
