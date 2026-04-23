use std::io::{Read, Seek, SeekFrom};

use byteorder::{LittleEndian, ReadBytesExt};
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

/// One entry in an HFS0 partition.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Hfs0Entry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
    pub hash: [u8; 32],
    pub hashed_region_size: u32,
    pub hash_ok: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Hfs0Partition {
    pub name: String,
    pub header_offset: u64,
    pub data_base: u64,
    pub entries: Vec<Hfs0Entry>,
}

#[derive(Clone, Debug)]
pub struct Xci {
    pub partitions: Vec<Hfs0Partition>,
}

/// XCI header is 0x200 bytes. The root HFS0 partition offset lives at 0x130
/// (u64 LE) per the gamecard spec.
const XCI_HEADER_MAGIC_OFFSET: u64 = 0x100;
const XCI_HFS0_OFFSET_OFFSET: u64 = 0x130;

pub fn read_xci<R: Read + Seek>(reader: &mut R) -> AppResult<Xci> {
    reader.seek(SeekFrom::Start(XCI_HEADER_MAGIC_OFFSET))?;
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"HEAD" {
        return Err(AppError::Malformed(format!(
            "XCI magic mismatch: {:02X?}",
            magic
        )));
    }

    reader.seek(SeekFrom::Start(XCI_HFS0_OFFSET_OFFSET))?;
    let root_offset = reader.read_u64::<LittleEndian>()?;

    let root = read_hfs0_partition(reader, root_offset, "root")?;

    let mut partitions = Vec::with_capacity(1 + root.entries.len());
    let child_entries = root.entries.clone();
    partitions.push(root);

    for e in &child_entries {
        match read_hfs0_partition(reader, e.data_offset, &e.name) {
            Ok(p) => partitions.push(p),
            Err(err) => {
                partitions.push(Hfs0Partition {
                    name: e.name.clone(),
                    header_offset: e.data_offset,
                    data_base: e.data_offset,
                    entries: vec![Hfs0Entry {
                        name: format!("(error: {err})"),
                        data_offset: e.data_offset,
                        size: 0,
                        hash: [0u8; 32],
                        hashed_region_size: 0,
                        hash_ok: false,
                    }],
                });
            }
        }
    }

    Ok(Xci { partitions })
}

pub fn read_hfs0_partition<R: Read + Seek>(
    reader: &mut R,
    container_offset: u64,
    partition_name: &str,
) -> AppResult<Hfs0Partition> {
    reader.seek(SeekFrom::Start(container_offset))?;

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"HFS0" {
        return Err(AppError::Malformed(format!(
            "HFS0 magic mismatch at 0x{:X}: {:02X?}",
            container_offset, magic
        )));
    }

    let file_count = reader.read_u32::<LittleEndian>()? as usize;
    let string_table_size = reader.read_u32::<LittleEndian>()? as usize;
    let _reserved = reader.read_u32::<LittleEndian>()?;

    if file_count > 10_000 {
        return Err(AppError::Malformed(format!(
            "HFS0 file count too large: {file_count}"
        )));
    }

    // Each HFS0 entry: 0x40 bytes
    // 0x00 u64 offset
    // 0x08 u64 size
    // 0x10 u32 name offset
    // 0x14 u32 hashed region size
    // 0x18 u64 padding
    // 0x20 [u8; 0x20] SHA-256 of first `hashed_region_size` bytes of file
    let mut entries_raw: Vec<(u64, u64, u32, u32, [u8; 32])> =
        Vec::with_capacity(file_count);
    for _ in 0..file_count {
        let offset = reader.read_u64::<LittleEndian>()?;
        let size = reader.read_u64::<LittleEndian>()?;
        let name_offset = reader.read_u32::<LittleEndian>()?;
        let hashed_region_size = reader.read_u32::<LittleEndian>()?;
        let _padding = reader.read_u64::<LittleEndian>()?;
        let mut hash = [0u8; 32];
        reader.read_exact(&mut hash)?;
        entries_raw.push((offset, size, name_offset, hashed_region_size, hash));
    }

    let mut string_table = vec![0u8; string_table_size];
    reader.read_exact(&mut string_table)?;

    let header_size = 0x10 + file_count * 0x40 + string_table_size;
    let data_base = container_offset + header_size as u64;

    let mut entries = Vec::with_capacity(file_count);
    for (offset, size, name_offset, hashed_region_size, hash) in entries_raw {
        let name = read_cstring(&string_table, name_offset as usize);
        let absolute_offset = data_base + offset;

        let hash_ok = if hashed_region_size > 0 {
            let region = hashed_region_size.min(size as u32).min(1 << 20);
            reader.seek(SeekFrom::Start(absolute_offset))?;
            let mut buf = vec![0u8; region as usize];
            if reader.read_exact(&mut buf).is_ok() {
                let got: [u8; 32] = Sha256::digest(&buf).into();
                got == hash
            } else {
                false
            }
        } else {
            true
        };

        entries.push(Hfs0Entry {
            name,
            data_offset: absolute_offset,
            size,
            hash,
            hashed_region_size,
            hash_ok,
        });
    }

    Ok(Hfs0Partition {
        name: partition_name.to_string(),
        header_offset: container_offset,
        data_base,
        entries,
    })
}

fn read_cstring(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    let end = table[offset..]
        .iter()
        .position(|&b| b == 0)
        .map(|i| offset + i)
        .unwrap_or(table.len());
    String::from_utf8_lossy(&table[offset..end]).into_owned()
}
