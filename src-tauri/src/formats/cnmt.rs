#![allow(dead_code)]
//! CNMT (Content Meta) parser.
//!
//! The CNMT is the Switch equivalent of a Wii-U TMD: a binary manifest
//! that declares every NCA in a title, its type, its expected SHA-256, and
//! its size. Found inside the Meta NCA (content_type=1) under a PFS0
//! section, as a single `.cnmt` file.

use byteorder::{LittleEndian, ReadBytesExt};
use serde::Serialize;

use crate::error::{AppError, AppResult};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CnmtContentType {
    Meta,
    Program,
    Data,
    Control,
    HtmlDocument,
    LegalInformation,
    DeltaFragment,
    Unknown,
}

impl CnmtContentType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Meta,
            1 => Self::Program,
            2 => Self::Data,
            3 => Self::Control,
            4 => Self::HtmlDocument,
            5 => Self::LegalInformation,
            6 => Self::DeltaFragment,
            _ => Self::Unknown,
        }
    }
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CnmtMetaType {
    SystemProgram,
    SystemData,
    SystemUpdate,
    BootImagePackage,
    BootImagePackageSafe,
    Application,
    Patch,
    AddOnContent,
    Delta,
    Unknown,
}

impl CnmtMetaType {
    fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::SystemProgram,
            0x02 => Self::SystemData,
            0x03 => Self::SystemUpdate,
            0x04 => Self::BootImagePackage,
            0x05 => Self::BootImagePackageSafe,
            0x80 => Self::Application,
            0x81 => Self::Patch,
            0x82 => Self::AddOnContent,
            0x83 => Self::Delta,
            _ => Self::Unknown,
        }
    }

    pub fn is_application_like(&self) -> bool {
        matches!(
            self,
            Self::Application | Self::Patch | Self::AddOnContent | Self::Delta
        )
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct CnmtContentEntry {
    pub hash: [u8; 32],
    pub nca_id: [u8; 16],
    pub size: u64, // 48-bit on the wire
    pub content_type: CnmtContentType,
    pub id_offset: u8,
}

impl CnmtContentEntry {
    pub fn nca_id_hex(&self) -> String {
        hex::encode(self.nca_id)
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Cnmt {
    pub title_id: u64,
    pub title_version: u32,
    pub meta_type: CnmtMetaType,
    pub required_download_system_version: u32,
    /// The "base" title this meta targets:
    ///   Application → patch_id (Application extended header)
    ///   Patch       → application_id
    ///   AddOn       → application_id
    pub application_id: Option<u64>,
    pub required_application_version: Option<u32>,
    pub content_entries: Vec<CnmtContentEntry>,
}

impl Cnmt {
    pub fn parse(buf: &[u8]) -> AppResult<Self> {
        if buf.len() < 0x20 {
            return Err(AppError::Malformed("CNMT smaller than header".into()));
        }
        let title_id = (&buf[0x00..0x08]).read_u64::<LittleEndian>()?;
        let title_version = (&buf[0x08..0x0C]).read_u32::<LittleEndian>()?;
        let meta_type = CnmtMetaType::from_u8(buf[0x0C]);
        let extended_header_size =
            (&buf[0x0E..0x10]).read_u16::<LittleEndian>()? as usize;
        let content_count =
            (&buf[0x10..0x12]).read_u16::<LittleEndian>()? as usize;
        let _content_meta_count =
            (&buf[0x12..0x14]).read_u16::<LittleEndian>()? as usize;
        // 0x14 attribute, 0x15..0x18 reserved
        let required_download_system_version =
            (&buf[0x18..0x1C]).read_u32::<LittleEndian>()?;
        // 0x1C..0x20 reserved

        let extended = &buf.get(0x20..0x20 + extended_header_size).unwrap_or(&[]);
        let (application_id, required_application_version) = match meta_type {
            CnmtMetaType::Application => {
                if extended.len() >= 0x10 {
                    let patch_id =
                        (&extended[0x00..0x08]).read_u64::<LittleEndian>()?;
                    let required_sys_ver =
                        (&extended[0x08..0x0C]).read_u32::<LittleEndian>()?;
                    let _ = required_sys_ver;
                    // The "application id" for an Application IS its own title_id.
                    // `patch_id` tells us the patch that supersedes it.
                    let _ = patch_id;
                    (Some(title_id), None)
                } else {
                    (Some(title_id), None)
                }
            }
            CnmtMetaType::Patch => {
                if extended.len() >= 0x10 {
                    let application_id =
                        (&extended[0x00..0x08]).read_u64::<LittleEndian>()?;
                    let required_app_ver =
                        (&extended[0x08..0x0C]).read_u32::<LittleEndian>()?;
                    (Some(application_id), Some(required_app_ver))
                } else {
                    (None, None)
                }
            }
            CnmtMetaType::AddOnContent => {
                if extended.len() >= 0x10 {
                    let application_id =
                        (&extended[0x00..0x08]).read_u64::<LittleEndian>()?;
                    let required_app_ver =
                        (&extended[0x08..0x0C]).read_u32::<LittleEndian>()?;
                    (Some(application_id), Some(required_app_ver))
                } else {
                    (None, None)
                }
            }
            _ => (None, None),
        };

        let entries_start = 0x20 + extended_header_size;
        let entries_end = entries_start + content_count * 0x38;
        if buf.len() < entries_end {
            return Err(AppError::Malformed(format!(
                "CNMT truncated: need {entries_end} bytes, got {}",
                buf.len()
            )));
        }

        let mut content_entries = Vec::with_capacity(content_count);
        for i in 0..content_count {
            let base = entries_start + i * 0x38;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&buf[base..base + 32]);
            let mut nca_id = [0u8; 16];
            nca_id.copy_from_slice(&buf[base + 32..base + 48]);
            // size is 6 bytes little-endian.
            let size_bytes = &buf[base + 48..base + 54];
            let mut size = 0u64;
            for (i, b) in size_bytes.iter().enumerate() {
                size |= (*b as u64) << (8 * i);
            }
            let content_type = CnmtContentType::from_u8(buf[base + 54]);
            let id_offset = buf[base + 55];
            content_entries.push(CnmtContentEntry {
                hash,
                nca_id,
                size,
                content_type,
                id_offset,
            });
        }

        Ok(Self {
            title_id,
            title_version,
            meta_type,
            required_download_system_version,
            application_id,
            required_application_version,
            content_entries,
        })
    }
}

/// Display a title version as the Switch UI does: major.minor.micro.bugfix.
/// Raw title version is a u32 where the top 2 bits are major etc per
/// switchbrew. A simple decomposition that matches ns.em / Goldleaf:
pub fn format_title_version(v: u32) -> String {
    let major = (v >> 26) & 0x3F;
    let minor = (v >> 20) & 0x3F;
    let micro = (v >> 16) & 0x0F;
    let bugfix = v & 0xFFFF;
    format!("{major}.{minor}.{micro}-{bugfix}")
}
