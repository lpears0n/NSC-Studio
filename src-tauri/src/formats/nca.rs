use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use byteorder::{LittleEndian, ReadBytesExt};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::crypto::aes_xts::aes_xts_decrypt;
use crate::crypto::rsa_pss::verify_rsa_pss_sha256;
use crate::error::{AppError, AppResult};
use crate::formats::nca_constants;
use crate::keys::KeySet;

pub const NCA_HEADER_SIZE: usize = 0xC00;
const XTS_SECTOR_SIZE: usize = 0x200;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SigState {
    Valid,
    Invalid,
    NotChecked,
}

#[derive(Serialize, Clone, Debug)]
pub struct NcaVerifyReport {
    pub file_name: String,
    pub size: u64,
    pub title_id: Option<String>,
    pub content_type: Option<String>,
    pub sdk_version: Option<String>,
    pub master_key_rev: Option<u8>,
    pub has_rights_id: bool,
    pub header_signature_state: SigState,
    pub header_hash_valid: bool,
    pub key_area_valid: bool,
    pub full_hash_valid: Option<bool>,
    /// Deep-verify: SHA-256 of the NCA body matched against the hash declared
    /// in the Meta NCA's CNMT (TMD-equivalent). `None` if not checked.
    pub content_hash_valid: Option<bool>,
    /// Deep-verify: PFS0 HierarchicalSha256 or IVFC hash-tree inside each
    /// section. `None` if not checked.
    pub hash_tree_valid: Option<bool>,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

pub fn error_report(name: &str, size: u64, msg: impl Into<String>) -> NcaVerifyReport {
    NcaVerifyReport {
        file_name: name.to_string(),
        size,
        title_id: None,
        content_type: None,
        sdk_version: None,
        master_key_rev: None,
        has_rights_id: false,
        header_signature_state: SigState::NotChecked,
        header_hash_valid: false,
        key_area_valid: false,
        full_hash_valid: None,
        content_hash_valid: None,
        hash_tree_valid: None,
        errors: vec![msg.into()],
        notes: Vec::new(),
    }
}

/// Verify an NCA embedded at `offset..offset+size` within `path`. `size` is
/// the declared logical size of the NCA (for containers this comes from the
/// PFS0/HFS0 entry).
pub fn verify_nca_embedded(
    path: &Path,
    name: &str,
    offset: u64,
    size: u64,
    keys: Option<&KeySet>,
) -> AppResult<NcaVerifyReport> {
    if size as usize <= NCA_HEADER_SIZE {
        return Ok(error_report(
            name,
            size,
            format!("file too small for NCA header ({size} bytes)"),
        ));
    }

    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;

    let mut header_enc = vec![0u8; NCA_HEADER_SIZE];
    file.read_exact(&mut header_enc)
        .map_err(|e| AppError::Malformed(format!("short read on NCA header: {e}")))?;

    let Some(keys) = keys else {
        return Ok(error_report(
            name,
            size,
            "keys.txt not configured; cannot verify NCA header",
        ));
    };
    let Some(header_key) = keys.header_key.as_ref() else {
        return Ok(error_report(
            name,
            size,
            "header_key missing from keys.txt",
        ));
    };

    let mut header = header_enc.clone();
    let (k1, k2) = header_key.split_at(16);
    let k1: &[u8; 16] = k1.try_into().unwrap();
    let k2: &[u8; 16] = k2.try_into().unwrap();
    aes_xts_decrypt(k1, k2, XTS_SECTOR_SIZE, 0, &mut header);

    let magic = &header[0x200..0x204];
    if magic != b"NCA3" && magic != b"NCA2" {
        return Ok(error_report(
            name,
            size,
            format!(
                "NCA magic mismatch after XTS decrypt (got {:02X?}). Wrong header_key or not an NCA.",
                magic
            ),
        ));
    }

    let fields = parse_header_fields(&header)?;

    // ---- Header signature (RSA-2048-PSS) over bytes [0x200..0x400] ----
    let mut errors: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let header_signature_state = {
        let mut signature = [0u8; 0x100];
        signature.copy_from_slice(&header[0x000..0x100]);
        let msg = &header[0x200..0x400];
        let modulus = nca_constants::modulus_for_sig_key_gen(fields.sig_key_gen);
        let ok = verify_rsa_pss_sha256(modulus, &signature, msg);
        if ok {
            SigState::Valid
        } else {
            notes.push(
                "header RSA signature did not verify against production pubkey \
                 (may be a homebrew / CFW / modified NCA)"
                    .to_string(),
            );
            SigState::Invalid
        }
    };

    // ---- Per-section FS-header hashes ----
    // For each of the 4 sections, the main header stores a SHA-256 at
    // 0x280 + i*0x20 of the 0x200-byte FS header at 0x400 + i*0x200.
    let mut header_hash_valid = true;
    for i in 0..4 {
        let entry = &fields.section_entries[i];
        if !entry.is_present() {
            continue;
        }
        let fs_header = &header[0x400 + i * 0x200..0x400 + (i + 1) * 0x200];
        let expected = &header[0x280 + i * 0x20..0x280 + (i + 1) * 0x20];
        let got: [u8; 32] = Sha256::digest(fs_header).into();
        if got.as_slice() != expected {
            header_hash_valid = false;
            errors.push(format!(
                "section {i} FS-header hash mismatch"
            ));
        }
    }

    // ---- Key-area decryption probe ----
    let master_key_rev = std::cmp::max(fields.key_generation_old, fields.key_generation);
    let mut key_area_valid = true;

    if fields.rights_id.iter().any(|&b| b != 0) {
        // Title-rights NCA: key area is unused; rely on title key from ticket.
        // We can't verify without the ticket, so mark as neutral.
        key_area_valid = true;
    } else {
        let kak_idx = fields.kak_index.min(2) as usize;
        let mut any_non_zero = false;
        let mut decrypt_succeeded = false;
        for slot in 0..4 {
            let base = 0x300 + slot * 0x10;
            let mut wrapped = [0u8; 16];
            wrapped.copy_from_slice(&header[base..base + 16]);
            if wrapped.iter().any(|&b| b != 0) {
                any_non_zero = true;
                if let Some(_decrypted) =
                    keys.decrypt_key_area(&wrapped, master_key_rev, kak_idx)
                {
                    decrypt_succeeded = true;
                } else {
                    errors.push(format!(
                        "key area slot {slot}: KAK(master_key_{:02x}, idx {}) missing",
                        KeySet::get_master_key_index(master_key_rev),
                        kak_idx
                    ));
                    key_area_valid = false;
                }
            }
        }
        if any_non_zero && !decrypt_succeeded {
            key_area_valid = false;
        }
        if !any_non_zero {
            // All-zero key area is uncommon but not strictly invalid.
            key_area_valid = true;
        }
    }

    Ok(NcaVerifyReport {
        file_name: name.to_string(),
        size,
        title_id: Some(format!("{:016X}", fields.title_id)),
        content_type: Some(content_type_name(fields.content_type).to_string()),
        sdk_version: Some(format!(
            "{}.{}.{}.{}",
            (fields.sdk_version >> 24) & 0xFF,
            (fields.sdk_version >> 16) & 0xFF,
            (fields.sdk_version >> 8) & 0xFF,
            fields.sdk_version & 0xFF,
        )),
        master_key_rev: Some(master_key_rev),
        has_rights_id: fields.rights_id.iter().any(|&b| b != 0),
        header_signature_state,
        header_hash_valid,
        key_area_valid,
        full_hash_valid: None,
        content_hash_valid: None,
        hash_tree_valid: None,
        errors,
        notes,
    })
}

#[derive(Debug)]
struct SectionEntry {
    media_start: u32,
    media_end: u32,
}

impl SectionEntry {
    fn is_present(&self) -> bool {
        self.media_end > self.media_start
    }
}

#[derive(Debug)]
struct HeaderFields {
    content_type: u8,
    key_generation_old: u8,
    kak_index: u8,
    title_id: u64,
    sdk_version: u32,
    key_generation: u8,
    sig_key_gen: u8,
    rights_id: [u8; 16],
    section_entries: [SectionEntry; 4],
}

fn parse_header_fields(header: &[u8]) -> AppResult<HeaderFields> {
    // Offsets are within the decrypted header. Body starts at 0x200 (NCA3 magic).
    let body = &header[0x200..];
    let mut rdr = std::io::Cursor::new(body);

    // 0x00: magic (u32)
    rdr.set_position(0x04);
    let _distribution_type = rdr.read_u8()?;
    let content_type = rdr.read_u8()?;
    let key_generation_old = rdr.read_u8()?;
    let kak_index = rdr.read_u8()?;
    let _content_size = rdr.read_u64::<LittleEndian>()?;
    let title_id = rdr.read_u64::<LittleEndian>()?;
    let _content_index = rdr.read_u32::<LittleEndian>()?;
    let sdk_version = rdr.read_u32::<LittleEndian>()?;
    let key_generation = rdr.read_u8()?;
    let sig_key_gen = rdr.read_u8()?;
    // skip reserved (0x222..0x230)
    rdr.set_position(0x30);

    let mut rights_id = [0u8; 16];
    rdr.read_exact(&mut rights_id)?;

    let mut sections = Vec::with_capacity(4);
    for _ in 0..4 {
        let media_start = rdr.read_u32::<LittleEndian>()?;
        let media_end = rdr.read_u32::<LittleEndian>()?;
        let _unk1 = rdr.read_u32::<LittleEndian>()?;
        let _unk2 = rdr.read_u32::<LittleEndian>()?;
        sections.push(SectionEntry {
            media_start,
            media_end,
        });
    }
    let section_entries: [SectionEntry; 4] = sections.try_into().unwrap();

    Ok(HeaderFields {
        content_type,
        key_generation_old,
        kak_index,
        title_id,
        sdk_version,
        key_generation,
        sig_key_gen,
        rights_id,
        section_entries,
    })
}

fn content_type_name(t: u8) -> &'static str {
    match t {
        0 => "Program",
        1 => "Meta",
        2 => "Control",
        3 => "Manual",
        4 => "Data",
        5 => "PublicData",
        _ => "Unknown",
    }
}
