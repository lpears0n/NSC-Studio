//! NSZ / XCZ helpers. NSZ is a PFS0 where NCA entries have been replaced
//! with NCZ (zstd-compressed NCA) files; XCZ is the XCI equivalent in the
//! `secure` partition. Both decompress to the same on-disk structure as
//! their uncompressed cousins, so we reuse PFS0/HFS0 builders downstream.
//!
//! Strategy: write the decompressed NCAs to a caller-supplied temp
//! directory, then feed the resulting `(name, path)` list to
//! `pfs0_build::write_pfs0` (for NSZ) or into an HFS0 rebuild (for XCZ;
//! not yet implemented — one thing at a time).

use std::fs::File;
use std::path::{Path, PathBuf};

use super::ncz;
use super::pfs0;
use super::pfs0_build::{Pfs0Entry, Pfs0Source, write_pfs0};
use crate::error::{AppError, AppResult};

/// Stream-decompress an NSZ to a standard NSP at `output`. Every `.ncz`
/// entry is decompressed to the OS temp dir (a fresh sub-folder so
/// concurrent jobs don't collide), and every other entry is copied
/// verbatim. The resulting NSP is byte-identical to what `nsz -D` would
/// emit on the reference Python implementation.
///
/// `progress(0.0..=1.0)` fires frequently — once per ~1 MB of decompressed
/// NCZ data and on every non-NCZ entry transition.
pub fn decompress_nsz_to_nsp<F>(
    source: &Path,
    output: &Path,
    progress: &F,
) -> AppResult<NszDecompressStats>
where
    F: Fn(f32) + Send + Sync,
{
    let mut input = File::open(source)?;
    let pfs = pfs0::read_pfs0(&mut input, 0).map_err(|e| {
        AppError::Malformed(format!("NSZ outer PFS0 parse error: {e}"))
    })?;

    // Work directory for decompressed NCAs. Use a per-job subfolder so
    // parallel decompressions don't stomp on each other.
    let work_dir = fresh_temp_dir("nsc-studio-nsz")?;

    // Estimate total bytes we'll write so progress is meaningful. NCZ
    // entries contribute their decompressed-NCA size (we peek at the NCZ
    // header to learn this), everything else contributes its own size.
    let mut total_out: u64 = 0;
    let mut ncz_ranges: Vec<(usize, u64, u64)> = Vec::new(); // (entry_idx, processed_so_far_base, decompressed_size)
    for (i, e) in pfs.entries.iter().enumerate() {
        let lname = e.name.to_ascii_lowercase();
        if lname.ends_with(".ncz") {
            // Peek at the NCZ header to learn the decompressed size.
            let dsize = peek_ncz_decompressed_size(source, e.data_offset, e.size)
                .unwrap_or(e.size); // fall back to compressed size
            ncz_ranges.push((i, total_out, dsize));
            total_out += dsize;
        } else {
            total_out += e.size;
        }
    }
    let total_out_f = total_out.max(1) as f32;

    // Decompress each .ncz to the work dir and remember its path.
    let mut temp_nca_paths: Vec<PathBuf> = Vec::with_capacity(ncz_ranges.len());
    let mut ncz_name_to_nca_name: Vec<(String, String)> = Vec::new();
    let mut ncas_decompressed = 0usize;
    for (entry_idx, entry_base, dsize) in ncz_ranges {
        let entry = &pfs.entries[entry_idx];
        // Create a temp .nca alongside the NCZ, streamed directly from the
        // NSZ via an unpack step — the NCZ reader expects a standalone file,
        // so we first copy the NCZ bytes out, then decompress.
        let ncz_temp = work_dir.join(&entry.name);
        copy_range(source, entry.data_offset, entry.size, &ncz_temp)?;

        let nca_name = ncz_to_nca_name(&entry.name);
        let nca_temp = work_dir.join(&nca_name);

        let base = entry_base as f32;
        ncz::decompress_to_nca(&ncz_temp, &nca_temp, &|p| {
            let step = (dsize as f32) * p;
            progress((base + step) / total_out_f);
        })?;

        // Drop the NCZ copy now that we've got its NCA.
        let _ = std::fs::remove_file(&ncz_temp);

        let accumulated = entry_base + dsize;
        progress((accumulated as f32) / total_out_f);
        ncz_name_to_nca_name.push((entry.name.clone(), nca_name));
        temp_nca_paths.push(nca_temp);
        ncas_decompressed += 1;
    }

    // Build the output NSP. For every original entry we pick either:
    //   - the decompressed NCA on disk (for .ncz entries)
    //   - a zero-copy range of the source NSZ (for .tik, .cert, anything else)
    let mut entries: Vec<Pfs0Entry> = Vec::with_capacity(pfs.entries.len());
    let mut ncz_iter = ncz_name_to_nca_name.iter().peekable();
    let mut nca_iter = temp_nca_paths.iter().peekable();
    for e in &pfs.entries {
        let lname = e.name.to_ascii_lowercase();
        if lname.ends_with(".ncz") {
            let (_orig, nca_name) = ncz_iter.next().ok_or_else(|| {
                AppError::Other("ncz bookkeeping desync".into())
            })?;
            let nca_path = nca_iter
                .next()
                .ok_or_else(|| AppError::Other("ncz path bookkeeping desync".into()))?;
            let size = std::fs::metadata(nca_path)?.len();
            entries.push(Pfs0Entry {
                name: nca_name.clone(),
                source: Pfs0Source::Range {
                    path: nca_path.as_path(),
                    offset: 0,
                    size,
                },
            });
        } else {
            entries.push(Pfs0Entry {
                name: e.name.clone(),
                source: Pfs0Source::Range {
                    path: source,
                    offset: e.data_offset,
                    size: e.size,
                },
            });
        }
    }

    let written = write_pfs0(&entries, output, &|p| {
        // Second phase after decompression — slide progress forward.
        progress(0.98 + 0.02 * p);
    })?;

    // Clean up temp NCAs now that the final NSP is on disk.
    for p in &temp_nca_paths {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_dir(&work_dir);

    progress(1.0);
    Ok(NszDecompressStats {
        ncas_decompressed,
        output_size: written,
    })
}

pub struct NszDecompressStats {
    pub ncas_decompressed: usize,
    pub output_size: u64,
}

fn peek_ncz_decompressed_size(
    source: &Path,
    offset: u64,
    size: u64,
) -> AppResult<u64> {
    use std::io::{Read, Seek, SeekFrom};
    if size < ncz::NCA_HEADER_SIZE + 16 {
        return Err(AppError::Malformed("NCZ too small for header peek".into()));
    }
    let mut f = File::open(source)?;
    // Copy just the NCZ header region into a scratch file-backed reader.
    // Simpler: parse directly from the NSZ by making a temp mini-file.
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; ncz::NCA_HEADER_SIZE as usize + 0x2000];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    // Write to a tiny tempfile so the existing reader API can consume it.
    // This avoids a second code path for peeking.
    let tmp = fresh_temp_dir("nsc-studio-nsz-peek")?;
    let peek_path = tmp.join("peek.ncz");
    std::fs::write(&peek_path, &buf)?;
    let mut peek_file = File::open(&peek_path)?;
    let res = ncz::read_header(&mut peek_file);
    // Best-effort cleanup.
    let _ = std::fs::remove_file(&peek_path);
    let _ = std::fs::remove_dir(&tmp);
    res.map(|h| h.decompressed_nca_size())
}

fn ncz_to_nca_name(ncz_name: &str) -> String {
    // Replace trailing ".ncz" with ".nca". Most real-world NSZs use lowercase.
    if let Some(stem) = ncz_name.strip_suffix(".ncz") {
        return format!("{stem}.nca");
    }
    if let Some(stem) = ncz_name.strip_suffix(".NCZ") {
        return format!("{stem}.nca");
    }
    format!("{ncz_name}.nca")
}

fn copy_range(
    src: &Path,
    offset: u64,
    size: u64,
    dst: &Path,
) -> AppResult<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut input = File::open(src)?;
    input.seek(SeekFrom::Start(offset))?;
    let mut output = File::create(dst)?;
    let mut remaining = size;
    let mut buf = vec![0u8; 1 << 20];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = input.read(&mut buf[..want])?;
        if n == 0 {
            return Err(AppError::Malformed(format!(
                "unexpected EOF copying NCZ range from {}",
                src.display()
            )));
        }
        output.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn fresh_temp_dir(prefix: &str) -> AppResult<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("{prefix}-{nanos:x}"));
        if !candidate.exists() {
            std::fs::create_dir_all(&candidate)?;
            return Ok(candidate);
        }
    }
    Err(AppError::Other(
        "could not allocate a unique temp dir".into(),
    ))
}
