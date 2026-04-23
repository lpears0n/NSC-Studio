//! PFS0 (aka "NSP") builder. Writes a standard Nintendo PartitionFs
//! container from a sequence of named byte sources. Used by the Convert
//! pipeline (XCI -> NSP) and anywhere we need to repack NCA + ticket + cert
//! into a single .nsp.
//!
//! Layout written:
//! ```text
//! 0x00  "PFS0"
//! 0x04  file_count (u32 LE)
//! 0x08  string_table_size (u32 LE, aligned so data starts on 0x10)
//! 0x0C  reserved
//! 0x10  file_entries[file_count] each 0x18:
//!       0x00 data_offset (u64) - relative to data base
//!       0x08 data_size   (u64)
//!       0x10 name_offset (u32) - into string table
//!       0x14 reserved    (u32)
//! 0x10 + 0x18*N  string table (null-terminated names, padded)
//! data_base      concatenated file bodies
//! ```

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use byteorder::{LittleEndian, WriteBytesExt};

use crate::error::{AppError, AppResult};

/// A single source file for the PFS0 builder.
///
/// Data can live either inside an existing file (for zero-copy streaming from
/// an XCI or another NSP) or be provided as an in-memory byte buffer.
#[allow(dead_code)]
pub enum Pfs0Source<'a> {
    Range {
        path: &'a Path,
        offset: u64,
        size: u64,
    },
    Bytes {
        bytes: Vec<u8>,
    },
}

impl<'a> Pfs0Source<'a> {
    pub fn size(&self) -> u64 {
        match self {
            Pfs0Source::Range { size, .. } => *size,
            Pfs0Source::Bytes { bytes } => bytes.len() as u64,
        }
    }
}

pub struct Pfs0Entry<'a> {
    pub name: String,
    pub source: Pfs0Source<'a>,
}

/// Write a PFS0 file. `progress(0.0..=1.0)` is called periodically as the
/// file bodies stream through.
pub fn write_pfs0<F>(
    entries: &[Pfs0Entry<'_>],
    output: &Path,
    progress: &F,
) -> AppResult<u64>
where
    F: Fn(f32) + Send + Sync,
{
    if entries.is_empty() {
        return Err(AppError::Other("cannot build an empty PFS0".into()));
    }

    // Build the string table up front. Every name is null-terminated and
    // stored in the order it appears in `entries`.
    let mut string_table: Vec<u8> = Vec::new();
    let mut name_offsets: Vec<u32> = Vec::with_capacity(entries.len());
    for e in entries {
        name_offsets.push(string_table.len() as u32);
        string_table.extend_from_slice(e.name.as_bytes());
        string_table.push(0);
    }
    // Pad so the data base lands on a 0x10 boundary.
    let header_preamble = 0x10 + entries.len() * 0x18;
    let raw_header = header_preamble + string_table.len();
    let aligned_header = (raw_header + 0x0F) & !0x0F;
    let padding = aligned_header - raw_header;
    string_table.extend(std::iter::repeat(0u8).take(padding));

    let data_base = aligned_header as u64;

    // Compute per-entry data offsets (relative to data base).
    let mut offsets: Vec<u64> = Vec::with_capacity(entries.len());
    let mut running: u64 = 0;
    for e in entries {
        offsets.push(running);
        running = running.checked_add(e.source.size()).ok_or_else(|| {
            AppError::Other("PFS0 total size overflows u64".into())
        })?;
    }
    let total_data: u64 = running;

    let mut out = File::create(output)?;
    // Magic
    out.write_all(b"PFS0")?;
    out.write_u32::<LittleEndian>(entries.len() as u32)?;
    out.write_u32::<LittleEndian>(string_table.len() as u32)?;
    out.write_u32::<LittleEndian>(0)?; // reserved

    // File entries
    for (i, e) in entries.iter().enumerate() {
        out.write_u64::<LittleEndian>(offsets[i])?;
        out.write_u64::<LittleEndian>(e.source.size())?;
        out.write_u32::<LittleEndian>(name_offsets[i])?;
        out.write_u32::<LittleEndian>(0)?;
        let _ = e; // silence unused if future code needs it
    }

    // String table (already null-terminated + aligned)
    out.write_all(&string_table)?;

    // Stream file bodies
    const BUF_SIZE: usize = 1024 * 1024;
    let mut buf = vec![0u8; BUF_SIZE];
    let mut written: u64 = 0;
    for e in entries {
        match &e.source {
            Pfs0Source::Range { path, offset, size } => {
                let mut input = File::open(path)?;
                input.seek(SeekFrom::Start(*offset))?;
                let mut remaining = *size;
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = input.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(AppError::Malformed(format!(
                            "unexpected EOF while copying {} ({} bytes left)",
                            e.name, remaining
                        )));
                    }
                    out.write_all(&buf[..n])?;
                    written += n as u64;
                    remaining -= n as u64;
                    if total_data > 0 {
                        progress((written as f32) / (total_data as f32));
                    }
                }
            }
            Pfs0Source::Bytes { bytes } => {
                out.write_all(bytes)?;
                written += bytes.len() as u64;
                if total_data > 0 {
                    progress((written as f32) / (total_data as f32));
                }
            }
        }
    }

    Ok(data_base + total_data)
}
