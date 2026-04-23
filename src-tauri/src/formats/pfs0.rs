use std::io::{Read, Seek, SeekFrom};

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::{AppError, AppResult};

/// Parsed PFS0 container entry.
#[derive(Clone, Debug)]
pub struct Pfs0Entry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Pfs0 {
    pub entries: Vec<Pfs0Entry>,
    pub data_base_offset: u64,
}

/// Read a PFS0 from a reader starting at `container_offset` (the absolute
/// offset of the `PFS0` magic within the file). Returned entry offsets are
/// absolute within the file.
pub fn read_pfs0<R: Read + Seek>(
    reader: &mut R,
    container_offset: u64,
) -> AppResult<Pfs0> {
    reader.seek(SeekFrom::Start(container_offset))?;

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"PFS0" {
        return Err(AppError::Malformed(format!(
            "PFS0 magic mismatch: got {:02X?}",
            magic
        )));
    }

    let file_count = reader.read_u32::<LittleEndian>()? as usize;
    let string_table_size = reader.read_u32::<LittleEndian>()? as usize;
    let _reserved = reader.read_u32::<LittleEndian>()?;

    if file_count > 10_000 {
        return Err(AppError::Malformed(format!(
            "PFS0 file count too large: {file_count}"
        )));
    }

    // File entries: 0x18 bytes each
    let mut entries_raw = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        let data_offset = reader.read_u64::<LittleEndian>()?;
        let size = reader.read_u64::<LittleEndian>()?;
        let name_offset = reader.read_u32::<LittleEndian>()? as usize;
        let _reserved = reader.read_u32::<LittleEndian>()?;
        entries_raw.push((data_offset, size, name_offset));
    }

    let mut string_table = vec![0u8; string_table_size];
    reader.read_exact(&mut string_table)?;

    let header_size = 0x10 + file_count * 0x18 + string_table_size;
    let data_base = container_offset + header_size as u64;

    let mut entries = Vec::with_capacity(file_count);
    for (data_offset, size, name_offset) in entries_raw {
        let name = read_cstring(&string_table, name_offset);
        entries.push(Pfs0Entry {
            name,
            data_offset: data_base + data_offset,
            size,
        });
    }

    Ok(Pfs0 {
        entries,
        data_base_offset: data_base,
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
