use std::collections::HashMap;
use std::path::Path;

use crate::crypto::aes_ecb::{aes_ecb_decrypt_block, aes_ecb_encrypt_block};
use crate::error::{AppError, AppResult};

pub const MAX_MASTER_KEYS: usize = 32;

#[derive(Clone, Debug, Default)]
pub struct KeySet {
    raw: HashMap<String, Vec<u8>>,
    pub header_key: Option<[u8; 32]>,
    pub key_area_keys: [[Option<[u8; 16]>; 3]; MAX_MASTER_KEYS],
    pub title_keks: [Option<[u8; 16]>; MAX_MASTER_KEYS],
}

impl KeySet {
    pub fn load_from_file(path: &Path) -> AppResult<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_text(&text)
    }

    pub fn from_text(text: &str) -> AppResult<Self> {
        let mut raw: HashMap<String, Vec<u8>> = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some(eq) = line.find('=') else { continue };
            let name = line[..eq].trim().to_ascii_lowercase();
            let value = line[eq + 1..].trim();
            let Some(value) = value.split_whitespace().next() else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let Ok(bytes) = hex::decode(value) else { continue };
            raw.insert(name, bytes);
        }

        let mut ks = KeySet {
            raw,
            ..Default::default()
        };
        ks.derive()?;
        Ok(ks)
    }

    pub fn raw_count(&self) -> usize {
        self.raw.len()
    }

    pub fn raw(&self, name: &str) -> Option<&[u8]> {
        self.raw.get(&name.to_ascii_lowercase()).map(|v| v.as_slice())
    }

    #[allow(dead_code)]
    fn require(&self, name: &str, len: usize) -> AppResult<&[u8]> {
        let v = self
            .raw(name)
            .ok_or_else(|| AppError::MissingKey(name.to_string()))?;
        if v.len() != len {
            return Err(AppError::MissingKey(format!(
                "{name} has wrong length {}, expected {}",
                v.len(),
                len
            )));
        }
        Ok(v)
    }

    fn optional(&self, name: &str, len: usize) -> Option<Vec<u8>> {
        self.raw(name).filter(|v| v.len() == len).map(|v| v.to_vec())
    }

    fn derive(&mut self) -> AppResult<()> {
        if let Some(h) = self.raw("header_key") {
            if h.len() == 32 {
                let mut a = [0u8; 32];
                a.copy_from_slice(h);
                self.header_key = Some(a);
            }
        }

        let titlekek_source = self.optional("titlekek_source", 16);
        let kak_sources = [
            self.optional("key_area_key_application_source", 16),
            self.optional("key_area_key_ocean_source", 16),
            self.optional("key_area_key_system_source", 16),
        ];
        let aes_kek_generation_source = self.optional("aes_kek_generation_source", 16);
        let aes_key_generation_source = self.optional("aes_key_generation_source", 16);

        for i in 0..MAX_MASTER_KEYS {
            let name = if i == 0 {
                "master_key_00".to_string()
            } else {
                format!("master_key_{:02x}", i)
            };
            let Some(master_key) = self.optional(&name, 16) else {
                continue;
            };

            if let Some(src) = &titlekek_source {
                let mut out = [0u8; 16];
                aes_ecb_decrypt_block(&master_key, src, &mut out);
                self.title_keks[i] = Some(out);
            }

            for (idx, src_opt) in kak_sources.iter().enumerate() {
                if let (Some(kak_src), Some(kek_src), Some(key_src)) = (
                    src_opt,
                    &aes_kek_generation_source,
                    &aes_key_generation_source,
                ) {
                    let mut kek = [0u8; 16];
                    aes_ecb_decrypt_block(&master_key, kek_src, &mut kek);
                    let mut step2 = [0u8; 16];
                    aes_ecb_decrypt_block(&kek, kak_src, &mut step2);
                    let mut final_kak = [0u8; 16];
                    aes_ecb_decrypt_block(&step2, key_src, &mut final_kak);
                    self.key_area_keys[i][idx] = Some(final_kak);
                }
            }
        }

        Ok(())
    }

    pub fn get_master_key_index(revision: u8) -> usize {
        if revision > 0 {
            (revision - 1) as usize
        } else {
            0
        }
    }

    #[allow(dead_code)]
    pub fn decrypt_title_key(
        &self,
        encrypted: &[u8; 16],
        master_key_rev: u8,
    ) -> Option<[u8; 16]> {
        let idx = Self::get_master_key_index(master_key_rev);
        let titlekek = self.title_keks.get(idx).and_then(|v| v.as_ref())?;
        let mut out = [0u8; 16];
        aes_ecb_decrypt_block(titlekek, encrypted, &mut out);
        Some(out)
    }

    pub fn decrypt_key_area(
        &self,
        wrapped: &[u8; 16],
        master_key_rev: u8,
        kak_idx: usize,
    ) -> Option<[u8; 16]> {
        let idx = Self::get_master_key_index(master_key_rev);
        let kak = self
            .key_area_keys
            .get(idx)
            .and_then(|a| a.get(kak_idx))
            .and_then(|v| v.as_ref())?;
        let mut out = [0u8; 16];
        aes_ecb_decrypt_block(kak, wrapped, &mut out);
        Some(out)
    }

    #[allow(dead_code)]
    pub fn encrypt_key_area(
        &self,
        plain: &[u8; 16],
        master_key_rev: u8,
        kak_idx: usize,
    ) -> Option<[u8; 16]> {
        let idx = Self::get_master_key_index(master_key_rev);
        let kak = self
            .key_area_keys
            .get(idx)
            .and_then(|a| a.get(kak_idx))
            .and_then(|v| v.as_ref())?;
        let mut out = [0u8; 16];
        aes_ecb_encrypt_block(kak, plain, &mut out);
        Some(out)
    }
}
