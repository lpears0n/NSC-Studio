#![allow(dead_code)]
//! RomFs — the file system that lives inside the RomFs section of Control
//! / Manual / HtmlDocument / etc. NCAs. We only need enough to locate and
//! read a file by path (e.g. `/control.nacp`), so this is a minimal walker,
//! not a fully general implementation.
//!
//! RomFs binary layout (all little-endian, offsets from start of decrypted
//! RomFs data):
//!
//! ```text
//! 0x00  u64 header_size             (usually 0x50)
//! 0x08  u64 dir_hash_table_offset
//! 0x10  u64 dir_hash_table_size
//! 0x18  u64 dir_table_offset
//! 0x20  u64 dir_table_size
//! 0x28  u64 file_hash_table_offset
//! 0x30  u64 file_hash_table_size
//! 0x38  u64 file_table_offset
//! 0x40  u64 file_table_size
//! 0x48  u64 file_data_offset
//! ```
//!
//! Each Directory entry (in dir_table):
//!   u32 parent_offset
//!   u32 next_sibling_offset   (0xFFFFFFFF if none)
//!   u32 first_child_offset    (0xFFFFFFFF if none)
//!   u32 first_file_offset     (0xFFFFFFFF if none)
//!   u32 hash_next_offset
//!   u32 name_length
//!   u8  name[name_length] (padded to 4)
//!
//! Each File entry (in file_table):
//!   u32 parent_dir_offset
//!   u32 next_sibling_offset
//!   u64 data_offset      (relative to file_data_offset)
//!   u64 size
//!   u32 hash_next_offset
//!   u32 name_length
//!   u8  name[name_length] (padded to 4)

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::{AppError, AppResult};

use super::nca_body::{NcaContext, SectionInfo};

const ROOT_DIR_OFFSET: u32 = 0;
const INVALID_OFFSET: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug)]
pub struct RomFsHeader {
    pub dir_table_offset: u64,
    pub dir_table_size: u64,
    pub file_table_offset: u64,
    pub file_table_size: u64,
    pub file_data_offset: u64,
}

pub struct RomFsView {
    pub header: RomFsHeader,
    pub dir_table: Vec<u8>,
    pub file_table: Vec<u8>,
    /// Offset of the RomFs image start inside the enclosing NCA section.
    pub image_base: u64,
}

impl RomFsView {
    pub fn load(
        ctx: &mut NcaContext,
        section: &SectionInfo,
        image_base: u64,
    ) -> AppResult<Self> {
        // Read the RomFs 0x50-byte header.
        let header_bytes = ctx.read_section(section, image_base, 0x50)?;
        let header_size = (&header_bytes[0x00..0x08]).read_u64::<LittleEndian>()?;
        if header_size < 0x50 {
            return Err(AppError::Malformed(format!(
                "RomFs header too small: {header_size}"
            )));
        }
        let dir_table_offset =
            (&header_bytes[0x18..0x20]).read_u64::<LittleEndian>()?;
        let dir_table_size =
            (&header_bytes[0x20..0x28]).read_u64::<LittleEndian>()?;
        let file_table_offset =
            (&header_bytes[0x38..0x40]).read_u64::<LittleEndian>()?;
        let file_table_size =
            (&header_bytes[0x40..0x48]).read_u64::<LittleEndian>()?;
        let file_data_offset =
            (&header_bytes[0x48..0x50]).read_u64::<LittleEndian>()?;

        // Safety cap: don't read absurd sizes (RomFs tables for Control NCA
        // are always kilobytes, not megabytes).
        const MAX_TABLE: u64 = 64 * 1024 * 1024;
        if dir_table_size > MAX_TABLE || file_table_size > MAX_TABLE {
            return Err(AppError::Malformed(format!(
                "RomFs table too large: dir={dir_table_size} file={file_table_size}"
            )));
        }

        let dir_table =
            ctx.read_section(section, image_base + dir_table_offset, dir_table_size)?;
        let file_table = ctx.read_section(
            section,
            image_base + file_table_offset,
            file_table_size,
        )?;

        Ok(Self {
            header: RomFsHeader {
                dir_table_offset,
                dir_table_size,
                file_table_offset,
                file_table_size,
                file_data_offset,
            },
            dir_table,
            file_table,
            image_base,
        })
    }

    /// Find a file entry given an absolute path like "/control.nacp".
    /// Returns (data_offset_in_section, size) on success.
    pub fn lookup_file(&self, path: &str) -> Option<(u64, u64)> {
        let clean = path.trim_start_matches('/');
        let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return None;
        }
        // Walk directories down to the parent of the leaf.
        let mut dir = ROOT_DIR_OFFSET;
        for comp in &parts[..parts.len() - 1] {
            dir = self.find_child_dir(dir, comp)?;
        }
        let leaf_name = parts[parts.len() - 1];
        let (data_off_in_data_region, size) = self.find_file_in_dir(dir, leaf_name)?;
        Some((
            self.image_base + self.header.file_data_offset + data_off_in_data_region,
            size,
        ))
    }

    /// List files in a directory by absolute path.
    pub fn list_files(&self, path: &str) -> Vec<(String, u64, u64)> {
        let clean = path.trim_start_matches('/');
        let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty()).collect();
        let mut dir = ROOT_DIR_OFFSET;
        for comp in &parts {
            match self.find_child_dir(dir, comp) {
                Some(c) => dir = c,
                None => return Vec::new(),
            }
        }
        self.list_files_in_dir(dir)
    }

    fn find_child_dir(&self, parent_off: u32, name: &str) -> Option<u32> {
        let mut cur = self.dir_first_child(parent_off)?;
        while cur != INVALID_OFFSET {
            let (n, next_sibling) = self.dir_name_and_sibling(cur)?;
            if n == name {
                return Some(cur);
            }
            cur = next_sibling;
        }
        None
    }

    fn find_file_in_dir(&self, parent_off: u32, name: &str) -> Option<(u64, u64)> {
        let mut cur = self.dir_first_file(parent_off)?;
        while cur != INVALID_OFFSET {
            let (n, next_sibling, data_off, size) = self.file_fields(cur)?;
            if n.eq_ignore_ascii_case(name) {
                return Some((data_off, size));
            }
            cur = next_sibling;
        }
        None
    }

    fn list_files_in_dir(&self, parent_off: u32) -> Vec<(String, u64, u64)> {
        let mut out = Vec::new();
        let Some(mut cur) = self.dir_first_file(parent_off) else {
            return out;
        };
        while cur != INVALID_OFFSET {
            let Some((n, next_sibling, data_off, size)) = self.file_fields(cur)
            else {
                break;
            };
            out.push((n, data_off, size));
            cur = next_sibling;
        }
        out
    }

    fn dir_first_child(&self, off: u32) -> Option<u32> {
        let base = off as usize;
        if base + 0x18 > self.dir_table.len() {
            return None;
        }
        (&self.dir_table[base + 0x08..base + 0x0C])
            .read_u32::<LittleEndian>()
            .ok()
    }

    fn dir_first_file(&self, off: u32) -> Option<u32> {
        let base = off as usize;
        if base + 0x18 > self.dir_table.len() {
            return None;
        }
        (&self.dir_table[base + 0x0C..base + 0x10])
            .read_u32::<LittleEndian>()
            .ok()
    }

    fn dir_name_and_sibling(&self, off: u32) -> Option<(String, u32)> {
        let base = off as usize;
        if base + 0x18 > self.dir_table.len() {
            return None;
        }
        let next_sibling =
            (&self.dir_table[base + 0x04..base + 0x08])
                .read_u32::<LittleEndian>()
                .ok()?;
        let name_len =
            (&self.dir_table[base + 0x14..base + 0x18])
                .read_u32::<LittleEndian>()
                .ok()? as usize;
        let name_start = base + 0x18;
        if name_start + name_len > self.dir_table.len() {
            return None;
        }
        let name =
            String::from_utf8_lossy(&self.dir_table[name_start..name_start + name_len])
                .into_owned();
        Some((name, next_sibling))
    }

    fn file_fields(&self, off: u32) -> Option<(String, u32, u64, u64)> {
        let base = off as usize;
        if base + 0x20 > self.file_table.len() {
            return None;
        }
        let next_sibling = (&self.file_table[base + 0x04..base + 0x08])
            .read_u32::<LittleEndian>()
            .ok()?;
        let data_off = (&self.file_table[base + 0x08..base + 0x10])
            .read_u64::<LittleEndian>()
            .ok()?;
        let size = (&self.file_table[base + 0x10..base + 0x18])
            .read_u64::<LittleEndian>()
            .ok()?;
        let name_len = (&self.file_table[base + 0x1C..base + 0x20])
            .read_u32::<LittleEndian>()
            .ok()? as usize;
        let name_start = base + 0x20;
        if name_start + name_len > self.file_table.len() {
            return None;
        }
        let name = String::from_utf8_lossy(
            &self.file_table[name_start..name_start + name_len],
        )
        .into_owned();
        Some((name, next_sibling, data_off, size))
    }
}
