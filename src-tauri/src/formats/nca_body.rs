//! NCA body reader — decrypts section content on the fly, exposes parsed
//! FS-header info, and implements the hash-tree integrity checks
//! (HierarchicalSha256 / PFS0 SuperHash + HierarchicalIntegrity / IVFC).
//!
//! This is the layer between the raw file bytes and the higher-level
//! CNMT / RomFs / NACP parsers. Given an NCA inside a container we build an
//! `NcaContext`; callers then read decrypted byte ranges from any section.
#![allow(dead_code)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use byteorder::{LittleEndian, ReadBytesExt};
use sha2::{Digest, Sha256};

use crate::crypto::aes_ctr::aes_ctr_crypt;
use crate::crypto::aes_xts::aes_xts_decrypt;
use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

use super::nca::NCA_HEADER_SIZE;

const XTS_SECTOR_SIZE: usize = 0x200;
const MEDIA_UNIT: u64 = 0x200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsType {
    PartitionFs,
    RomFs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashType {
    None,
    HierarchicalSha256, // PFS0
    HierarchicalIntegrity, // IVFC (RomFs)
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionType {
    None,
    AesXts,
    AesCtr,
    AesCtrEx,
    Other(u8),
}

#[derive(Clone, Debug)]
pub struct Pfs0HashInfo {
    pub master_hash: [u8; 32],
    pub block_size: u32,
    pub hash_table_offset: u64,
    pub hash_table_size: u64,
    pub pfs0_offset: u64,
    pub pfs0_size: u64,
}

#[derive(Clone, Debug)]
pub struct IvfcLevel {
    pub logical_offset: u64,
    pub size: u64,
    pub block_size: u32,
}

#[derive(Clone, Debug)]
pub struct IvfcHashInfo {
    pub num_levels: u32,
    pub master_hash: [u8; 32],
    /// Levels as described in the FS header. levels[i].block_size is
    /// typically a power-of-two block size; the data for level `i` lives at
    /// `logical_offset` within the decrypted section.
    pub levels: Vec<IvfcLevel>,
}

#[derive(Clone, Debug)]
pub enum HashInfo {
    None,
    Pfs0(Pfs0HashInfo),
    Ivfc(IvfcHashInfo),
}

#[derive(Clone, Debug)]
pub struct FsHeader {
    pub version: u16,
    pub fs_type: FsType,
    pub hash_type: HashType,
    pub encryption_type: EncryptionType,
    /// Raw 8 bytes from FS header offset 0x140 (unmodified).
    /// The effective AES-CTR nonce prefix depends on `ctr_convention` in
    /// `NcaContext`. Different Switch tool lineages disagree: LibHac reads it
    /// as a little-endian u64 and writes it big-endian (i.e. reversed), while
    /// hactool / nxdumptool use the raw bytes as-is. We store raw bytes here
    /// and apply the chosen convention at read time (with auto-detection).
    pub section_ctr: [u8; 8],
    pub hash_info: HashInfo,
    /// True if the section's FS header advertises a non-empty `SparseInfo`
    /// bucket (FS header 0x148..0x178). Sparse sections have a *logical* size
    /// that is larger than the on-disk `media_start..media_end` extent, so we
    /// cannot verify their hash tree with plain section reads.
    pub has_sparse: bool,
    /// True if the section's FS header advertises a non-empty
    /// `CompressionInfo` bucket (FS header 0x178..0x1A0). Same caveat as
    /// sparse: the logical section needs bucket-tree-backed reads that we
    /// don't support yet.
    pub has_compression: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtrConvention {
    /// Use file bytes [0x140..0x148] as-is (hactool / nxdumptool).
    Raw,
    /// Reverse those 8 bytes before placing them in the IV (LibHac).
    Reversed,
}

#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub index: usize,
    /// Absolute offset of the section start, in bytes, inside the underlying file.
    pub abs_offset: u64,
    /// Offset of the section start **relative to the beginning of the NCA**.
    /// This is what AES-CTR needs to seed the counter, per hactool /
    /// nxdumptool / LibHac (they all use NCA-relative offsets, not
    /// section-relative ones). Computed as `media_start * 0x200`.
    pub nca_rel_offset: u64,
    pub size: u64,
    pub fs_header: FsHeader,
}

/// A materialized NCA: opened file handle, decrypted header parse, and the
/// CTR body key ready for section reads.
pub struct NcaContext {
    pub file: File,
    pub nca_offset: u64,
    pub nca_size: u64,
    pub title_id: u64,
    pub content_type: u8,
    pub master_key_rev: u8,
    pub sections: Vec<SectionInfo>,
    pub body_key_ctr: Option<[u8; 16]>,
    pub has_rights_id: bool,
    pub rights_id: [u8; 16],
    /// Which byte ordering to apply to `FsHeader::section_ctr` when seeding
    /// the AES-CTR IV. Defaults to `Reversed` (LibHac convention); deep
    /// verify auto-detects the correct value by testing PFS0 magic on the
    /// Meta NCA and flipping if needed.
    pub ctr_convention: CtrConvention,
}

impl NcaContext {
    pub fn open(
        path: &Path,
        offset: u64,
        size: u64,
        keys: &KeySet,
    ) -> AppResult<Self> {
        Self::open_with_tickets(path, offset, size, keys, None)
    }

    /// Like `open`, but consults `tickets` for title-rights NCAs (where the
    /// body CTR key comes from the ticket's title key, not the NCA key area).
    pub fn open_with_tickets(
        path: &Path,
        offset: u64,
        size: u64,
        keys: &KeySet,
        tickets: Option<&super::ticket::TitleKeyDb>,
    ) -> AppResult<Self> {
        if (size as usize) < NCA_HEADER_SIZE {
            return Err(AppError::Malformed(format!(
                "NCA too small ({size} bytes)"
            )));
        }
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut header_enc = vec![0u8; NCA_HEADER_SIZE];
        file.read_exact(&mut header_enc)?;

        let header_key = keys
            .header_key
            .as_ref()
            .ok_or_else(|| AppError::MissingKey("header_key".into()))?;
        let (k1, k2) = header_key.split_at(16);
        let k1: &[u8; 16] = k1.try_into().unwrap();
        let k2: &[u8; 16] = k2.try_into().unwrap();
        let mut header = header_enc;
        aes_xts_decrypt(k1, k2, XTS_SECTOR_SIZE, 0, &mut header);

        let magic = &header[0x200..0x204];
        if magic != b"NCA3" && magic != b"NCA2" {
            return Err(AppError::Malformed(format!(
                "NCA magic mismatch after XTS decrypt: {:02X?}",
                magic
            )));
        }

        // Body of the header starts at 0x200 (after signatures).
        let body = &header[0x200..];
        let content_type = body[0x05];
        let key_generation_old = body[0x06];
        let kak_index = body[0x07].min(2) as usize;
        let title_id = (&body[0x10..0x18]).read_u64::<LittleEndian>()?;
        let key_generation = body[0x20];
        let master_key_rev = key_generation_old.max(key_generation);

        let mut rights_id = [0u8; 16];
        rights_id.copy_from_slice(&body[0x30..0x40]);
        let has_rights_id = rights_id.iter().any(|&b| b != 0);

        // Section entries are 4 × 0x10 at body[0x40..0x80].
        let mut sections: Vec<SectionInfo> = Vec::new();
        for i in 0..4 {
            let entry_off = 0x40 + i * 0x10;
            let media_start =
                (&body[entry_off..entry_off + 4]).read_u32::<LittleEndian>()? as u64;
            let media_end =
                (&body[entry_off + 4..entry_off + 8]).read_u32::<LittleEndian>()? as u64;
            if media_end <= media_start {
                continue;
            }
            let nca_rel_offset = media_start * MEDIA_UNIT;
            let abs_offset = offset + nca_rel_offset;
            let sec_size = (media_end - media_start) * MEDIA_UNIT;

            let fs_header_bytes = &header[0x400 + i * 0x200..0x400 + (i + 1) * 0x200];
            let fs_header = parse_fs_header(fs_header_bytes)?;
            sections.push(SectionInfo {
                index: i,
                abs_offset,
                nca_rel_offset,
                size: sec_size,
                fs_header,
            });
        }

        // Decrypt the key area to get the AES-CTR body key (slot 2).
        // For title-rights NCAs the body is encrypted with the title key
        // (derived from the ticket), so consult the TitleKeyDb built from the
        // container's .tik files.
        let body_key_ctr = if has_rights_id {
            tickets.and_then(|db| db.get(&rights_id).copied())
        } else {
            let mut wrapped = [0u8; 16];
            wrapped.copy_from_slice(&header[0x320..0x330]); // slot 2 = CTR body key
            if wrapped.iter().any(|&b| b != 0) {
                keys.decrypt_key_area(&wrapped, master_key_rev, kak_index)
            } else {
                None
            }
        };

        Ok(Self {
            file,
            nca_offset: offset,
            nca_size: size,
            title_id,
            content_type,
            master_key_rev,
            sections,
            body_key_ctr,
            has_rights_id,
            rights_id,
            ctr_convention: CtrConvention::Reversed,
        })
    }

    pub fn find_section(&self, fs_type: FsType) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.fs_header.fs_type == fs_type)
    }

    /// Read `size` decrypted bytes from `section_idx` starting at `section_offset`.
    pub fn read_section(
        &mut self,
        section: &SectionInfo,
        section_offset: u64,
        size: u64,
    ) -> AppResult<Vec<u8>> {
        if section_offset.saturating_add(size) > section.size {
            return Err(AppError::Malformed(format!(
                "read out of bounds: section {} size={} wanted {}..{}",
                section.index,
                section.size,
                section_offset,
                section_offset + size
            )));
        }

        let mut out = vec![0u8; size as usize];
        self.file
            .seek(SeekFrom::Start(section.abs_offset + section_offset))?;
        self.file.read_exact(&mut out)?;

        match section.fs_header.encryption_type {
            EncryptionType::None => Ok(out),
            EncryptionType::AesCtr => {
                let key = self.body_key_ctr.as_ref().ok_or_else(|| {
                    AppError::MissingKey(
                        "CTR body key not available (title rights / missing KAK)".into(),
                    )
                })?;
                let nonce = effective_nonce_prefix(
                    &section.fs_header.section_ctr,
                    self.ctr_convention,
                );
                // CTR counter is seeded with the NCA-relative byte position,
                // not the section-relative one. See hactool / nxdumptool /
                // LibHac: they all use `section_offset_within_nca + offset`.
                let counter_offset = section
                    .nca_rel_offset
                    .wrapping_add(section_offset);
                aes_ctr_crypt(key, &nonce, counter_offset, &mut out);
                Ok(out)
            }
            EncryptionType::AesCtrEx => {
                // BKTR (patch-NCA) sections — out of scope for a first pass.
                // Return the raw bytes and let the caller decide.
                Err(AppError::UnsupportedFormat(
                    "AES-CTR-Ex (BKTR patch) section not supported".into(),
                ))
            }
            EncryptionType::AesXts => Err(AppError::UnsupportedFormat(
                "AES-XTS section body not yet supported".into(),
            )),
            EncryptionType::Other(n) => Err(AppError::Malformed(format!(
                "unknown section encryption type {n}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// FS header parsing
// ---------------------------------------------------------------------------

fn parse_fs_header(buf: &[u8]) -> AppResult<FsHeader> {
    if buf.len() < 0x200 {
        return Err(AppError::Malformed("fs header truncated".into()));
    }
    let version = (&buf[0x00..0x02]).read_u16::<LittleEndian>()?;
    let fs_type_raw = buf[0x02];
    let hash_type_raw = buf[0x03];
    let enc_type_raw = buf[0x04];

    let fs_type = match fs_type_raw {
        0 => FsType::RomFs,
        1 => FsType::PartitionFs,
        _ => FsType::PartitionFs, // treat unknown as PFS0 for best-effort
    };
    let hash_type = match hash_type_raw {
        0 | 1 => HashType::None,
        2 => HashType::HierarchicalSha256,
        3 => HashType::HierarchicalIntegrity,
        n => HashType::Other(n),
    };
    let encryption_type = match enc_type_raw {
        0 | 1 => EncryptionType::None,
        2 => EncryptionType::AesXts,
        3 => EncryptionType::AesCtr,
        4 => EncryptionType::AesCtrEx,
        n => EncryptionType::Other(n),
    };

    // Section CTR (8 bytes) at offset 0x140 of FS header.
    // We store the RAW bytes here and apply the endianness convention at
    // read time via `NcaContext::ctr_convention`, because Switch tool
    // lineages disagree on which ordering is correct.
    let mut section_ctr = [0u8; 8];
    section_ctr.copy_from_slice(&buf[0x140..0x148]);

    // SparseInfo / CompressionInfo live in the FS header tail; a non-zero
    // bucket size in either is the signal Nintendo uses to say "this
    // section is backed by a bucket tree, not a flat encrypted blob".
    // We don't implement bucket-tree decoding yet, so we just flag the
    // condition so `verify_nca_hash_trees` can skip such sections with a
    // clear note instead of silently returning false.
    //
    //   SparseInfo       @ 0x148..0x178 (NcaBucketInfo + physical_offset + generation)
    //     0x148..0x150   u64 bucket_offset
    //     0x150..0x158   u64 bucket_size   <-- non-zero => sparse
    //   CompressionInfo  @ 0x178..0x1A0
    //     0x178..0x180   u64 bucket_offset
    //     0x180..0x188   u64 bucket_size   <-- non-zero => compressed
    let has_sparse = buf.len() >= 0x158
        && (&buf[0x150..0x158])
            .read_u64::<LittleEndian>()
            .map(|v| v != 0)
            .unwrap_or(false);
    let has_compression = buf.len() >= 0x188
        && (&buf[0x180..0x188])
            .read_u64::<LittleEndian>()
            .map(|v| v != 0)
            .unwrap_or(false);

    // Decode the hash info based on hash_type.
    let hash_info = match hash_type {
        HashType::HierarchicalSha256 => {
            let hd = &buf[0x08..0x100];
            let mut master_hash = [0u8; 32];
            master_hash.copy_from_slice(&hd[0x00..0x20]);
            let block_size = (&hd[0x20..0x24]).read_u32::<LittleEndian>()?;
            // 0x24..0x28 = layer_count (usually 2)
            let hash_table_offset =
                (&hd[0x28..0x30]).read_u64::<LittleEndian>()?;
            let hash_table_size =
                (&hd[0x30..0x38]).read_u64::<LittleEndian>()?;
            let pfs0_offset = (&hd[0x38..0x40]).read_u64::<LittleEndian>()?;
            let pfs0_size = (&hd[0x40..0x48]).read_u64::<LittleEndian>()?;
            HashInfo::Pfs0(Pfs0HashInfo {
                master_hash,
                block_size,
                hash_table_offset,
                hash_table_size,
                pfs0_offset,
                pfs0_size,
            })
        }
        HashType::HierarchicalIntegrity => {
            // IntegrityMetaInfo lives at FS header 0x08..0x100 (0xF8 bytes).
            // Layout (relative to IntegrityMetaInfo start, cf. hactool /
            // LibHac / nxdumptool):
            //   0x00  u32 magic ("IVFC")
            //   0x04  u32 version
            //   0x08  u32 master_hash_size
            //   0x0C  u32 num_levels          (<= 6 for Switch RomFs)
            //   0x10  IvfcLevelInfo levels[num_levels]   (each 0x18 bytes)
            //   0xA0  u8  signature_salt[0x20]
            //   0xC0  u8  master_hash[0x20]
            //   0xE0  u8  reserved[0x18]
            let hd = &buf[0x08..0x100];
            let num_levels_raw =
                (&hd[0x0C..0x10]).read_u32::<LittleEndian>()?;
            // Clamp to a sane upper bound so a corrupt / homebrew NCA can't
            // push us into garbage regions past the level array.
            let num_levels = num_levels_raw.clamp(1, 6);
            let mut master_hash = [0u8; 32];
            master_hash.copy_from_slice(&hd[0xC0..0xE0]);
            let mut levels = Vec::new();
            for i in 0..num_levels as usize {
                let base = 0x10 + i * 0x18;
                if base + 0x18 > 0xA0 {
                    // Level array ends at 0xA0 in IntegrityMetaInfo; anything
                    // past that is salt / master hash, not a level.
                    break;
                }
                let logical_offset =
                    (&hd[base..base + 8]).read_u64::<LittleEndian>()?;
                let size = (&hd[base + 8..base + 16]).read_u64::<LittleEndian>()?;
                let block_size_log2 =
                    (&hd[base + 16..base + 20]).read_u32::<LittleEndian>()?;
                let block_size = 1u32
                    .checked_shl(block_size_log2.min(31))
                    .unwrap_or(1);
                levels.push(IvfcLevel {
                    logical_offset,
                    size,
                    block_size,
                });
            }
            HashInfo::Ivfc(IvfcHashInfo {
                num_levels,
                master_hash,
                levels,
            })
        }
        _ => HashInfo::None,
    };

    Ok(FsHeader {
        version,
        fs_type,
        hash_type,
        encryption_type,
        section_ctr,
        hash_info,
        has_sparse,
        has_compression,
    })
}

/// Apply the selected byte-ordering convention to the raw 8 bytes read from
/// FS header 0x140..0x148 before they go into the AES-CTR IV.
pub fn effective_nonce_prefix(raw: &[u8; 8], conv: CtrConvention) -> [u8; 8] {
    match conv {
        CtrConvention::Raw => *raw,
        CtrConvention::Reversed => {
            let mut out = [0u8; 8];
            for i in 0..8 {
                out[i] = raw[7 - i];
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// Hash tree verifiers
// ---------------------------------------------------------------------------

/// Verify PFS0 / HierarchicalSha256 hash tree:
///   master_hash == SHA-256(hash_table)
///   hash_table[i] == SHA-256(pfs0_block[i])
pub fn verify_pfs0_hash_tree(
    ctx: &mut NcaContext,
    section: &SectionInfo,
    info: &Pfs0HashInfo,
) -> AppResult<bool> {
    crate::debug_log::log(
        "pfs0tree",
        format!(
            "section idx={} size=0x{:x} hash_table=0x{:x}+0x{:x} pfs0=0x{:x}+0x{:x} block=0x{:x} master[0..8]={:02X?}",
            section.index,
            section.size,
            info.hash_table_offset,
            info.hash_table_size,
            info.pfs0_offset,
            info.pfs0_size,
            info.block_size,
            &info.master_hash[0..8],
        ),
    );
    if info.hash_table_size == 0 || info.pfs0_size == 0 {
        return Ok(true); // nothing to verify
    }
    let hash_table = ctx
        .read_section(section, info.hash_table_offset, info.hash_table_size)
        .map_err(|e| {
            crate::debug_log::log(
                "pfs0tree",
                format!(
                    "  HASH TABLE READ FAILED: off=0x{:x} size=0x{:x} section_size=0x{:x} err={e}",
                    info.hash_table_offset, info.hash_table_size, section.size
                ),
            );
            e
        })?;

    let got_master: [u8; 32] = Sha256::digest(&hash_table).into();
    crate::debug_log::log(
        "pfs0tree",
        format!(
            "  got_master[0..8]={:02X?} table_first16={:02X?}",
            &got_master[0..8],
            &hash_table[..hash_table.len().min(16)],
        ),
    );
    if got_master != info.master_hash {
        crate::debug_log::log("pfs0tree", "  MASTER HASH MISMATCH");
        return Ok(false);
    }

    // 2. Check every block hash in the table.
    let block = info.block_size as u64;
    if block == 0 {
        return Ok(false);
    }
    let block_count = info.pfs0_size.div_ceil(block);
    let expected_table_len = block_count as usize * 32;
    if hash_table.len() < expected_table_len {
        return Ok(false);
    }

    let mut buf = vec![0u8; block as usize];
    for i in 0..block_count {
        let off = info.pfs0_offset + i * block;
        let remaining = info.pfs0_size - i * block;
        let this_size = remaining.min(block);
        buf.resize(this_size as usize, 0);
        let data = ctx.read_section(section, off, this_size).map_err(|e| {
            crate::debug_log::log(
                "pfs0tree",
                format!(
                    "  BLOCK {i}/{block_count} READ FAILED: off=0x{:x} sz=0x{:x} section_size=0x{:x} err={e}",
                    off, this_size, section.size
                ),
            );
            e
        })?;
        let got: [u8; 32] = Sha256::digest(&data).into();
        let expected = &hash_table[(i as usize) * 32..(i as usize + 1) * 32];
        if got.as_slice() != expected {
            crate::debug_log::log(
                "pfs0tree",
                format!(
                    "  BLOCK {i}/{block_count} MISMATCH: got[0..8]={:02X?} exp[0..8]={:02X?} off=0x{:x} sz=0x{:x}",
                    &got[0..8],
                    &expected[0..8],
                    off,
                    this_size,
                ),
            );
            return Ok(false);
        }
    }
    crate::debug_log::log("pfs0tree", "  PFS0 tree OK");
    Ok(true)
}

/// Verify IVFC / HierarchicalIntegrity hash tree.
/// Walks levels top-down: master hash over level 0; level i hashes level i+1;
/// the final level IS the file-system data.
pub fn verify_ivfc_hash_tree(
    ctx: &mut NcaContext,
    section: &SectionInfo,
    info: &IvfcHashInfo,
) -> AppResult<bool> {
    if info.levels.is_empty() {
        return Ok(true);
    }
    crate::debug_log::log(
        "ivfc",
        format!(
            "section idx={} size=0x{:x} num_levels={} master_hash[0..8]={:02X?}",
            section.index,
            section.size,
            info.num_levels,
            &info.master_hash[0..8]
        ),
    );
    for (i, lvl) in info.levels.iter().enumerate() {
        crate::debug_log::log(
            "ivfc",
            format!(
                "  level[{i}] logical_offset=0x{:x} size=0x{:x} block_size=0x{:x}",
                lvl.logical_offset, lvl.size, lvl.block_size
            ),
        );
    }
    // Master hash covers level 0.
    let l0 = &info.levels[0];
    let l0_bytes = ctx
        .read_section(section, l0.logical_offset, l0.size)
        .map_err(|e| {
            crate::debug_log::log(
                "ivfc",
                format!(
                    "  LEVEL 0 READ FAILED: off=0x{:x} size=0x{:x} section_size=0x{:x} err={e}",
                    l0.logical_offset, l0.size, section.size
                ),
            );
            e
        })?;
    let got_master: [u8; 32] = Sha256::digest(&l0_bytes).into();
    crate::debug_log::log(
        "ivfc",
        format!(
            "  got_master_sha256[0..8]={:02X?} l0_first16={:02X?}",
            &got_master[0..8],
            &l0_bytes[..l0_bytes.len().min(16)]
        ),
    );
    if got_master != info.master_hash {
        crate::debug_log::log("ivfc", "  MASTER HASH MISMATCH");
        return Ok(false);
    }

    // Each intermediate level's bytes are a concatenation of SHA-256 hashes
    // over `block_size`-sized chunks of the next level.
    let levels = &info.levels;
    let mut level_bytes: Vec<u8> = l0_bytes;
    for i in 0..levels.len().saturating_sub(1) {
        let next = &levels[i + 1];
        let block = next.block_size as u64;
        if block == 0 {
            return Ok(false);
        }
        let block_count = next.size.div_ceil(block);
        let expected_table_len = block_count as usize * 32;
        if level_bytes.len() < expected_table_len {
            return Ok(false);
        }

        // Verify each block of the next level against this level's hash table.
        // Blocks are always hashed as block_size-padded regions (tail zero-filled),
        // which is what Nintendo's IntegrityVerificationStorage does.
        let mut next_bytes = Vec::with_capacity(next.size as usize);
        let mut block_buf = vec![0u8; block as usize];
        for j in 0..block_count {
            let off = next.logical_offset + j * block;
            let remaining = next.size - j * block;
            let this_size = remaining.min(block);
            let data = ctx.read_section(section, off, this_size).map_err(|e| {
                crate::debug_log::log(
                    "ivfc",
                    format!(
                        "  LEVEL {} BLOCK {j}/{block_count} READ FAILED: off=0x{:x} sz=0x{:x} section_size=0x{:x} err={e}",
                        i + 1,
                        off,
                        this_size,
                        section.size
                    ),
                );
                e
            })?;
            // Pad with zeros to full block size for hashing.
            block_buf.fill(0);
            block_buf[..data.len()].copy_from_slice(&data);
            let got: [u8; 32] = Sha256::digest(&block_buf).into();
            let expected =
                &level_bytes[(j as usize) * 32..(j as usize + 1) * 32];
            if got.as_slice() != expected {
                crate::debug_log::log(
                    "ivfc",
                    format!(
                        "  LEVEL {} BLOCK {j}/{} MISMATCH: got[0..8]={:02X?} exp[0..8]={:02X?} off=0x{:x} sz=0x{:x} block=0x{:x}",
                        i + 1,
                        block_count,
                        &got[0..8],
                        &expected[0..8],
                        off,
                        this_size,
                        block,
                    ),
                );
                return Ok(false);
            }
            next_bytes.extend_from_slice(&data);
        }
        level_bytes = next_bytes;
    }

    crate::debug_log::log("ivfc", "  IVFC OK");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_raw_is_identity() {
        let raw: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(effective_nonce_prefix(&raw, CtrConvention::Raw), raw);
    }

    #[test]
    fn nonce_reversed_is_byte_swap() {
        let raw: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let expected: [u8; 8] = [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01];
        assert_eq!(
            effective_nonce_prefix(&raw, CtrConvention::Reversed),
            expected
        );
    }
}
