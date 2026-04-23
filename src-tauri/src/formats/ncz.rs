//! NCZ (zstd-compressed NCA) reader and decompressor.
//!
//! Format overview, verified against nsz, nxdumptool, and hactool:
//!
//! ```text
//! 0x0000..0x4000  : encrypted NCA header (XTS, copied verbatim from the
//!                   original NCA — the reader never touches it)
//! 0x4000..0x4008  : "NCZSECTN" (8 bytes)
//! 0x4008..0x4010  : section_count (u64 LE)
//! 0x4010..        : section_count × NczSection (0x40 bytes each):
//!                     offset          : u64 LE  (within original NCA file)
//!                     size            : u64 LE
//!                     crypto_type     : u64 LE  (0=plain, 1=XTS, 3=CTR, 4=BKTR)
//!                     _pad            : u64 LE
//!                     crypto_key      : 0x10
//!                     crypto_counter  : 0x10    (counter at `offset`; see below)
//! ```
//!
//! Immediately after the section table:
//!
//! - If the next 8 bytes equal `"NCZBLOCK"` → block mode. A block header
//!   follows, then `num_blocks` zstd streams of size
//!   `compressed_block_sizes[i]` each. Decompressed block size is
//!   `1 << block_size_exponent` (last block may be smaller).
//! - Otherwise → solid mode. A single zstd stream covering the entire body
//!   starts at the current file position.
//!
//! ### CTR counter semantics
//!
//! For each CTR section, `crypto_counter` is the full 16-byte counter as it
//! stands at the start of `section.offset`. The upper 8 bytes behave like a
//! nonce, the lower 8 bytes are `offset / 16` encoded big-endian. To
//! re-encrypt the plaintext at an NCA position `P` (with P ≥ section.offset
//! and P < section.offset + section.size), the counter's lower 8 bytes must
//! be `P / 16` big-endian.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::crypto::aes_ctr::aes_ctr_crypt;
use crate::error::{AppError, AppResult};

pub const NCA_HEADER_SIZE: u64 = 0x4000;
pub const NCZ_SECTION_MAGIC: &[u8; 8] = b"NCZSECTN";
pub const NCZ_BLOCK_MAGIC: &[u8; 8] = b"NCZBLOCK";

#[derive(Clone, Debug)]
pub struct NczSection {
    pub offset: u64,
    pub size: u64,
    pub crypto_type: u64,
    pub crypto_key: [u8; 16],
    pub crypto_counter: [u8; 16],
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct NczBlockHeader {
    pub version: u8,
    pub block_type: u8,
    pub block_size_exponent: u8,
    pub num_blocks: u32,
    pub decompressed_size: u64,
    pub compressed_block_sizes: Vec<u32>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub enum NczBody {
    /// Single zstd frame covering `decompressed_size` bytes.
    Solid { decompressed_size: u64 },
    Block(NczBlockHeader),
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct NczHeader {
    pub sections: Vec<NczSection>,
    pub body: NczBody,
    /// File offset where the zstd payload begins (immediately after the
    /// section table for solid mode, or immediately after the block header
    /// for block mode).
    pub payload_offset: u64,
}

impl NczHeader {
    /// Total size of the decompressed NCA body (not including the 0x4000-byte
    /// NCA header). Equals the sum of every section's size.
    pub fn decompressed_body_size(&self) -> u64 {
        self.sections.iter().map(|s| s.size).sum()
    }

    /// Total decompressed NCA size = 0x4000 header + body.
    pub fn decompressed_nca_size(&self) -> u64 {
        NCA_HEADER_SIZE + self.decompressed_body_size()
    }

    /// The lowest `offset` among all sections. This is where the body starts
    /// in the reconstructed NCA (typically 0x4000).
    pub fn body_start(&self) -> u64 {
        self.sections
            .iter()
            .map(|s| s.offset)
            .min()
            .unwrap_or(NCA_HEADER_SIZE)
    }
}

/// Read the NCZ header (section table + body type) from `file`. Assumes
/// `file` is positioned at the start of the file; leaves it at
/// `payload_offset` on success.
pub fn read_header(file: &mut File) -> AppResult<NczHeader> {
    file.seek(SeekFrom::Start(NCA_HEADER_SIZE))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if &magic != NCZ_SECTION_MAGIC {
        return Err(AppError::Malformed(format!(
            "NCZ section magic mismatch: got {:02X?}",
            magic
        )));
    }
    let section_count = file.read_u64::<LittleEndian>()?;
    if section_count == 0 || section_count > 16 {
        return Err(AppError::Malformed(format!(
            "implausible NCZ section count: {section_count}"
        )));
    }
    let mut sections = Vec::with_capacity(section_count as usize);
    for _ in 0..section_count {
        let offset = file.read_u64::<LittleEndian>()?;
        let size = file.read_u64::<LittleEndian>()?;
        let crypto_type = file.read_u64::<LittleEndian>()?;
        let _pad = file.read_u64::<LittleEndian>()?;
        let mut crypto_key = [0u8; 16];
        file.read_exact(&mut crypto_key)?;
        let mut crypto_counter = [0u8; 16];
        file.read_exact(&mut crypto_counter)?;
        sections.push(NczSection {
            offset,
            size,
            crypto_type,
            crypto_key,
            crypto_counter,
        });
    }

    // Peek for "NCZBLOCK" to distinguish block vs solid mode.
    let after_sections = file.stream_position()?;
    let mut peek = [0u8; 8];
    let peek_read = file.read(&mut peek)?;
    if peek_read == 8 && &peek == NCZ_BLOCK_MAGIC {
        let version = file.read_u8()?;
        let block_type = file.read_u8()?;
        let _pad = file.read_u8()?;
        let block_size_exponent = file.read_u8()?;
        if !(14..=32).contains(&block_size_exponent) {
            return Err(AppError::Malformed(format!(
                "implausible NCZ block_size_exponent: {block_size_exponent}"
            )));
        }
        let num_blocks = file.read_u32::<LittleEndian>()?;
        if num_blocks == 0 || num_blocks > 1_000_000 {
            return Err(AppError::Malformed(format!(
                "implausible NCZ num_blocks: {num_blocks}"
            )));
        }
        let decompressed_size = file.read_u64::<LittleEndian>()?;
        let mut compressed_block_sizes = Vec::with_capacity(num_blocks as usize);
        for _ in 0..num_blocks {
            compressed_block_sizes.push(file.read_u32::<LittleEndian>()?);
        }
        let payload_offset = file.stream_position()?;
        Ok(NczHeader {
            sections,
            body: NczBody::Block(NczBlockHeader {
                version,
                block_type,
                block_size_exponent,
                num_blocks,
                decompressed_size,
                compressed_block_sizes,
            }),
            payload_offset,
        })
    } else {
        // Solid mode — rewind to right after the section table.
        file.seek(SeekFrom::Start(after_sections))?;
        let total = sections.iter().map(|s| s.size).sum::<u64>();
        Ok(NczHeader {
            sections,
            body: NczBody::Solid {
                decompressed_size: total,
            },
            payload_offset: after_sections,
        })
    }
}

/// Decompress `src` (an NCZ) and write a regular NCA to `dst`. The NCA
/// header is copied unchanged; the body is zstd-decompressed and then
/// re-encrypted section-by-section with the NCZ-embedded crypto material so
/// the output is byte-identical to the original NCA.
///
/// `progress` is called with a value in `0.0..=1.0` at ~1 MB granularity.
pub fn decompress_to_nca<F>(src: &Path, dst: &Path, progress: &F) -> AppResult<u64>
where
    F: Fn(f32) + Send + Sync,
{
    let mut input = File::open(src)?;

    // 1. Copy NCA header verbatim.
    let mut output = File::create(dst)?;
    let mut header_buf = vec![0u8; NCA_HEADER_SIZE as usize];
    input.read_exact(&mut header_buf)?;
    output.write_all(&header_buf)?;

    // 2. Parse NCZ metadata; positions input at payload_offset.
    let header = read_header(&mut input)?;
    let total_decompressed = header.decompressed_body_size();

    // Sort sections by offset for fast lookup.
    let mut ordered = header.sections.clone();
    ordered.sort_by_key(|s| s.offset);
    // Sanity: sections should be contiguous from body_start.
    let body_start = header.body_start();
    let mut expected = body_start;
    for s in &ordered {
        if s.offset != expected {
            return Err(AppError::Malformed(format!(
                "NCZ section offsets not contiguous: expected 0x{:x}, got 0x{:x}",
                expected, s.offset
            )));
        }
        expected = s.offset.saturating_add(s.size);
    }

    // 3. Produce plaintext body by zstd decompression, re-encrypt on the fly,
    // and stream to output. Output file position starts at NCA_HEADER_SIZE
    // already (since we wrote the header).
    let mut encoder = BodyReencoder::new(ordered, body_start);
    let mut processed: u64 = 0;
    let mut next_report: u64 = 1 << 20; // 1 MB

    match &header.body {
        NczBody::Solid { .. } => {
            let mut decoder = zstd::Decoder::new(&mut input)?;
            let mut chunk = vec![0u8; 1 << 20];
            loop {
                let n = decoder.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                let slice = &mut chunk[..n];
                encoder.reencrypt(slice)?;
                output.write_all(slice)?;
                processed += n as u64;
                if processed >= next_report && total_decompressed > 0 {
                    progress((processed as f32) / (total_decompressed as f32));
                    next_report = processed + (1 << 20);
                }
            }
        }
        NczBody::Block(bh) => {
            let block_size = 1u64 << bh.block_size_exponent;
            for (i, &comp_size) in bh.compressed_block_sizes.iter().enumerate() {
                let mut compressed = vec![0u8; comp_size as usize];
                input.read_exact(&mut compressed)?;
                let mut plain = zstd::decode_all(&compressed[..])?;
                let expected_plain = if i as u32 + 1 == bh.num_blocks {
                    bh.decompressed_size - block_size * i as u64
                } else {
                    block_size
                };
                if plain.len() as u64 != expected_plain {
                    return Err(AppError::Malformed(format!(
                        "NCZ block {i}: decompressed {} bytes, expected {}",
                        plain.len(),
                        expected_plain
                    )));
                }
                encoder.reencrypt(&mut plain)?;
                output.write_all(&plain)?;
                processed += plain.len() as u64;
                if processed >= next_report && total_decompressed > 0 {
                    progress((processed as f32) / (total_decompressed as f32));
                    next_report = processed + (1 << 20);
                }
            }
        }
    }

    if processed != total_decompressed {
        return Err(AppError::Malformed(format!(
            "NCZ decompression produced {} bytes, expected {}",
            processed, total_decompressed
        )));
    }

    progress(1.0);
    output.flush()?;
    Ok(NCA_HEADER_SIZE + processed)
}

/// Maintains "which section am I in right now, and at what byte position"
/// state so we can re-encrypt streaming decompressed bytes without loading
/// everything into memory.
struct BodyReencoder {
    sections: Vec<NczSection>,
    /// Next byte position in the NCA we'll write. Monotonically increases.
    cursor: u64,
}

impl BodyReencoder {
    fn new(sections: Vec<NczSection>, body_start: u64) -> Self {
        Self {
            sections,
            cursor: body_start,
        }
    }

    /// Encrypt `buf` in place, advancing the cursor. `buf` represents bytes
    /// starting at NCA position `self.cursor` in the decompressed (plaintext)
    /// body. Handles the case where `buf` straddles a section boundary.
    fn reencrypt(&mut self, buf: &mut [u8]) -> AppResult<()> {
        let mut written: usize = 0;
        while written < buf.len() {
            let pos = self.cursor + written as u64;
            let section = self
                .sections
                .iter()
                .find(|s| pos >= s.offset && pos < s.offset.saturating_add(s.size))
                .ok_or_else(|| {
                    AppError::Malformed(format!(
                        "NCZ: no section covers NCA position 0x{:x}",
                        pos
                    ))
                })?;
            let end_of_section = section.offset.saturating_add(section.size);
            let want = ((end_of_section - pos) as usize).min(buf.len() - written);
            let slice = &mut buf[written..written + want];

            match section.crypto_type {
                0 | 1 => {
                    // Plaintext or XTS (not re-encrypting XTS here — these
                    // are header sections that should not appear in the
                    // body; treat as copy-through).
                }
                3 => {
                    // AES-CTR. Derive counter at `pos` from `crypto_counter`
                    // (which is the counter at `section.offset`).
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&section.crypto_counter[0..8]);
                    // `byte_offset` is what aes_ctr_crypt adds to seed the
                    // counter's lower 8 bytes. The counter at section.offset
                    // is encoded as (section.offset / 16) big-endian in the
                    // lower 8 bytes — so byte_offset = pos directly.
                    aes_ctr_crypt(&section.crypto_key, &nonce, pos, slice);
                }
                4 => {
                    return Err(AppError::UnsupportedFormat(
                        "NCZ section uses BKTR crypto (patch NCA); not yet supported".into(),
                    ));
                }
                other => {
                    return Err(AppError::Malformed(format!(
                        "NCZ section uses unknown crypto_type {other}"
                    )));
                }
            }

            written += want;
        }
        self.cursor += buf.len() as u64;
        Ok(())
    }
}
