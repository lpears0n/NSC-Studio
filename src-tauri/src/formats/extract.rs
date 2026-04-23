use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{AppError, AppResult};

use super::{FileKind, detect_kind, hfs0, pfs0};

/// Max per-copy chunk size. 8 MiB balances syscall overhead vs RAM usage and
/// is kind to progress reporting granularity.
const COPY_CHUNK: usize = 8 * 1024 * 1024;

#[derive(Serialize, Clone, Debug)]
pub struct ExtractedFile {
    pub name: String,
    pub path: String,
    pub size: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct ExtractResult {
    pub output_dir: String,
    pub kind: FileKind,
    pub files: Vec<ExtractedFile>,
    pub total_bytes: u64,
    pub duration_ms: u64,
}

pub fn extract_path<F>(
    source: &Path,
    output_dir: &Path,
    progress: &F,
) -> AppResult<ExtractResult>
where
    F: Fn(f32) + Send + Sync,
{
    let kind = detect_kind(source)?;
    let start = std::time::Instant::now();
    fs::create_dir_all(output_dir)?;

    let mut files: Vec<ExtractedFile> = Vec::new();
    let mut total_bytes: u64 = 0;

    match kind {
        FileKind::Nsp => {
            let mut reader = BufReader::with_capacity(1 << 20, File::open(source)?);
            let pfs = pfs0::read_pfs0(&mut reader, 0)?;
            let total: u64 = pfs.entries.iter().map(|e| e.size).sum();
            let mut copied: u64 = 0;

            for entry in pfs.entries {
                let dest = output_dir.join(sanitize_name(&entry.name));
                copy_range(
                    &mut reader,
                    entry.data_offset,
                    entry.size,
                    &dest,
                    |bytes| {
                        copied += bytes;
                        if total > 0 {
                            progress((copied as f64 / total as f64) as f32);
                        }
                    },
                )?;
                total_bytes += entry.size;
                files.push(ExtractedFile {
                    name: entry.name,
                    path: dest.to_string_lossy().into_owned(),
                    size: entry.size,
                });
            }
        }
        FileKind::Xci => {
            let mut reader = BufReader::with_capacity(1 << 20, File::open(source)?);
            let xci = hfs0::read_xci(&mut reader)?;
            let secure = xci
                .partitions
                .iter()
                .find(|p| p.name == "secure")
                .ok_or_else(|| AppError::Malformed("XCI has no 'secure' partition".into()))?;

            let total: u64 = secure.entries.iter().map(|e| e.size).sum();
            let mut copied: u64 = 0;
            let secure_dir = output_dir.join("secure");
            fs::create_dir_all(&secure_dir)?;

            for entry in &secure.entries {
                let dest = secure_dir.join(sanitize_name(&entry.name));
                copy_range(
                    &mut reader,
                    entry.data_offset,
                    entry.size,
                    &dest,
                    |bytes| {
                        copied += bytes;
                        if total > 0 {
                            progress((copied as f64 / total as f64) as f32);
                        }
                    },
                )?;
                total_bytes += entry.size;
                files.push(ExtractedFile {
                    name: format!("secure/{}", entry.name),
                    path: dest.to_string_lossy().into_owned(),
                    size: entry.size,
                });
            }
        }
        FileKind::Nca => {
            let size = fs::metadata(source)?.len();
            let dest = output_dir.join(
                source
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extracted.nca"),
            );
            fs::copy(source, &dest)?;
            total_bytes = size;
            files.push(ExtractedFile {
                name: dest
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extracted.nca")
                    .to_string(),
                path: dest.to_string_lossy().into_owned(),
                size,
            });
            progress(1.0);
        }
        FileKind::Nsz | FileKind::Xcz => {
            return Err(AppError::UnsupportedFormat(format!(
                "{:?} (zstd-compressed) extraction not yet supported. \
                 Decompress first with NSZ or nxdumptool.",
                kind
            )));
        }
        FileKind::Unknown => {
            return Err(AppError::UnsupportedFormat(
                source
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("(no extension)")
                    .to_string(),
            ));
        }
    }

    progress(1.0);

    Ok(ExtractResult {
        output_dir: output_dir.to_string_lossy().into_owned(),
        kind,
        files,
        total_bytes,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn copy_range<R: Read + Seek>(
    reader: &mut R,
    src_offset: u64,
    size: u64,
    dest: &Path,
    mut on_bytes: impl FnMut(u64),
) -> AppResult<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    reader.seek(SeekFrom::Start(src_offset))?;
    let mut out = BufWriter::with_capacity(1 << 20, File::create(dest)?);

    let mut buf = vec![0u8; COPY_CHUNK.min(size as usize).max(64 * 1024)];
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let got = reader.read(&mut buf[..want])?;
        if got == 0 {
            return Err(AppError::Malformed(format!(
                "unexpected EOF while copying to {}",
                dest.display()
            )));
        }
        out.write_all(&buf[..got])?;
        remaining -= got as u64;
        on_bytes(got as u64);
    }
    out.flush()?;
    Ok(())
}

fn sanitize_name(name: &str) -> PathBuf {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
            c if (c as u32) < 0x20 => '_',
            c => c,
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if cleaned.is_empty() {
        PathBuf::from("unnamed")
    } else {
        PathBuf::from(cleaned)
    }
}
