//! Nintendo Switch ticket (.tik) parsing and title-key derivation.
//!
//! A ticket unlocks a title-rights NCA: the NCA's `rights_id` is used to look
//! up the ticket, which contains a title-KEK-encrypted title key. That title
//! key, once decrypted with `titlekek_XX` (X = master_key_rev), is the
//! AES-128-CTR body key used to decrypt every section body in the NCA.
//!
//! Layout of a Switch ticket (always RSA-2048-SHA256 signed, file is 0x2C0
//! bytes):
//!
//! ```text
//! 0x000  sig_type (u32) = 0x10004
//! 0x004  signature (0x100 bytes)
//! 0x104  padding to 0x3C
//! 0x140  issuer string (0x40 bytes)
//! 0x180  encrypted title key (0x100 bytes; first 0x10 is the AES-ECB block
//!        for common tickets, full 0x100 is RSA-OAEP for personalized)
//! 0x280  format_version (u8)
//! 0x281  title_key_type (u8, 0 = Common, 1 = Personalized)
//! 0x282  ticket_version (u16)
//! 0x284  license_type (u8)
//! 0x285  master_key_rev (u8)
//! 0x286  ticket_property_mask (u16)
//! 0x290  ticket_id (u64)
//! 0x298  device_id (u64)
//! 0x2A0  rights_id (0x10 bytes)
//! 0x2B0  account_id, section info, ...
//! ```

use std::collections::HashMap;

use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

pub const TICKET_SIZE: usize = 0x2C0;

#[derive(Clone, Debug)]
pub struct Ticket {
    pub rights_id: [u8; 16],
    pub master_key_rev: u8,
    pub title_key_type: u8,
    pub encrypted_title_key: [u8; 16],
}

impl Ticket {
    pub fn parse(data: &[u8]) -> AppResult<Self> {
        if data.len() < TICKET_SIZE {
            return Err(AppError::Malformed(format!(
                "ticket too small: {} bytes (need {})",
                data.len(),
                TICKET_SIZE
            )));
        }
        let mut rights_id = [0u8; 16];
        rights_id.copy_from_slice(&data[0x2A0..0x2B0]);
        let title_key_type = data[0x281];
        let master_key_rev = data[0x285];
        let mut encrypted_title_key = [0u8; 16];
        encrypted_title_key.copy_from_slice(&data[0x180..0x190]);
        Ok(Self {
            rights_id,
            master_key_rev,
            title_key_type,
            encrypted_title_key,
        })
    }

    /// Returns the decrypted title key (= the NCA body CTR key) using the
    /// `titlekek_XX` corresponding to this ticket's master key revision.
    /// Personalized tickets (title_key_type == 1) are not supported: they're
    /// RSA-OAEP encrypted with the console's eticket_rsa_kek, which users
    /// don't have in their keys file.
    pub fn decrypt_title_key(&self, keys: &KeySet) -> Option<[u8; 16]> {
        if self.title_key_type != 0 {
            return None;
        }
        keys.decrypt_title_key(&self.encrypted_title_key, self.effective_master_key_rev())
    }

    /// The actual titlekek revision to use. In practice many NSP dumpers
    /// leave `ticket.master_key_rev` (byte 0x285) at 0 and rely on the
    /// Switch to derive the correct generation from `rights_id[15]` instead.
    /// We mirror nxdumptool / hactool / LibHac here and take the max of
    /// the two, which handles both well-formed and lazy-dumped tickets.
    pub fn effective_master_key_rev(&self) -> u8 {
        std::cmp::max(self.master_key_rev, self.rights_id[15])
    }
}

/// rights_id -> decrypted title key (ready to use as NCA body CTR key).
#[derive(Clone, Debug, Default)]
pub struct TitleKeyDb {
    inner: HashMap<[u8; 16], [u8; 16]>,
}

impl TitleKeyDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rights_id: [u8; 16], title_key: [u8; 16]) {
        self.inner.insert(rights_id, title_key);
    }

    pub fn get(&self, rights_id: &[u8; 16]) -> Option<&[u8; 16]> {
        self.inner.get(rights_id)
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}
