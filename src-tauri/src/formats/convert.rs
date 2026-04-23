//! Conversion pipeline. Rebuilds Switch containers into different shapes
//! without re-encrypting the NCA bodies (streaming copy only).
//!
//! Implemented this turn:
//!   * XCI to NSP (repack the `secure` partition's contents as a PFS0).
//!   * XCI trim (rewrite without trailing 0xFF padding).
//!   * Auto-rename using title info from deep verify.
//!
//! Planned for follow-up turns:
//!   * NSP to XCI (requires building an XCI header + 4 HFS0 partitions).
//!   * NSZ/XCZ decompression (requires zstd + the section-level block map).
//!   * NSP/XCI compression.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

use super::hfs0;
use super::pfs0_build::{Pfs0Entry, Pfs0Source, write_pfs0};

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum ConvertOp {
    XciToNsp,
    NspToXci,
    TrimXci,
    AutoRename,
    NszDecompress,
    XczDecompress,
}

#[derive(Serialize, Clone, Debug)]
pub struct ConvertResult {
    pub op: ConvertOp,
    pub source_path: String,
    pub output_path: String,
    pub input_size: u64,
    pub output_size: u64,
    pub entries_written: usize,
    pub duration_ms: u64,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// XCI -> NSP
// ---------------------------------------------------------------------------

pub fn xci_to_nsp<F>(
    source: &Path,
    output_dir: &Path,
    progress: &F,
) -> AppResult<ConvertResult>
where
    F: Fn(f32) + Send + Sync,
{
    let start = std::time::Instant::now();
    let mut input = File::open(source)?;
    let xci = hfs0::read_xci(&mut input)?;

    let secure = xci
        .partitions
        .iter()
        .find(|p| p.name == "secure")
        .ok_or_else(|| AppError::Malformed("XCI missing 'secure' partition".into()))?;
    if secure.entries.is_empty() {
        return Err(AppError::Malformed("XCI 'secure' partition is empty".into()));
    }

    // Build PFS0 entries streaming directly from the source file.
    let entries: Vec<Pfs0Entry> = secure
        .entries
        .iter()
        .map(|e| Pfs0Entry {
            name: e.name.clone(),
            source: Pfs0Source::Range {
                path: source,
                offset: e.data_offset,
                size: e.size,
            },
        })
        .collect();

    // Pick an output name. Prefer "<stem>.nsp" but avoid clobbering.
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("converted");
    let out_path = unique_output(output_dir, &format!("{stem}.nsp"))?;

    let total: u64 = entries.iter().map(|e| e.source.size()).sum();
    let output_size = write_pfs0(&entries, &out_path, progress)?;

    Ok(ConvertResult {
        op: ConvertOp::XciToNsp,
        source_path: source.to_string_lossy().into_owned(),
        output_path: out_path.to_string_lossy().into_owned(),
        input_size: std::fs::metadata(source)?.len(),
        output_size,
        entries_written: entries.len(),
        duration_ms: start.elapsed().as_millis() as u64,
        notes: if total == 0 {
            vec!["secure partition had zero total bytes".into()]
        } else {
            Vec::new()
        },
    })
}

// ---------------------------------------------------------------------------
// NSP -> XCI (stub — returns a precise NotImplemented error so the UI can
// show it clearly rather than produce a broken file.)
// ---------------------------------------------------------------------------

pub fn nsp_to_xci<F>(
    _source: &Path,
    _output_dir: &Path,
    _keys: Option<&KeySet>,
    _progress: &F,
) -> AppResult<ConvertResult>
where
    F: Fn(f32) + Send + Sync,
{
    Err(AppError::UnsupportedFormat(
        "NSP to XCI rebuild is not yet implemented in NSC Studio. \
         The XCI gamecard header has AES-128-CBC encrypted info fields \
         (xci_header_key) plus 4 HFS0 partitions (update/normal/secure/logo) \
         that require a non-trivial rebuild pipeline. Coming in a follow-up."
            .into(),
    ))
}

// ---------------------------------------------------------------------------
// XCI trim
// ---------------------------------------------------------------------------

/// Rewrites the XCI to a new file without the trailing 0xFF padding region.
/// Uses the `ValidDataEndAddress` field in the XCI header if present,
/// otherwise falls back to scanning from EOF.
pub fn trim_xci<F>(
    source: &Path,
    output_dir: &Path,
    progress: &F,
) -> AppResult<ConvertResult>
where
    F: Fn(f32) + Send + Sync,
{
    let start = std::time::Instant::now();
    let mut input = File::open(source)?;
    let input_size = input.metadata()?.len();

    // ValidDataEndAddress is at XCI header offset 0x120 (u64, in media units
    // of 0x200). A zero value means "unknown" and we need to scan.
    input.seek(SeekFrom::Start(0x120))?;
    let mut buf8 = [0u8; 8];
    input.read_exact(&mut buf8)?;
    let media_end = u64::from_le_bytes(buf8);
    let trimmed_size = if media_end > 0 {
        (media_end + 1) * 0x200
    } else {
        scan_trim_size(&mut input, input_size)?
    };

    if trimmed_size >= input_size {
        return Err(AppError::Other(format!(
            "XCI already minimally trimmed (file {input_size} bytes, \
             valid data end {trimmed_size} bytes)"
        )));
    }

    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("trimmed");
    let out_path = unique_output(output_dir, &format!("{stem}-trim.xci"))?;

    input.seek(SeekFrom::Start(0))?;
    let mut output = File::create(&out_path)?;
    const BUF: usize = 1024 * 1024;
    let mut chunk = vec![0u8; BUF];
    let mut written: u64 = 0;
    while written < trimmed_size {
        let want = (trimmed_size - written).min(BUF as u64) as usize;
        let n = input.read(&mut chunk[..want])?;
        if n == 0 {
            break;
        }
        output.write_all(&chunk[..n])?;
        written += n as u64;
        if trimmed_size > 0 {
            progress((written as f32) / (trimmed_size as f32));
        }
    }

    Ok(ConvertResult {
        op: ConvertOp::TrimXci,
        source_path: source.to_string_lossy().into_owned(),
        output_path: out_path.to_string_lossy().into_owned(),
        input_size,
        output_size: written,
        entries_written: 0,
        duration_ms: start.elapsed().as_millis() as u64,
        notes: vec![format!(
            "trimmed {} bytes of padding",
            input_size - written
        )],
    })
}

fn scan_trim_size<R: Read + Seek>(reader: &mut R, total: u64) -> AppResult<u64> {
    // Walk backwards in 64 KB windows until we find a non-0xFF byte.
    const WIN: u64 = 64 * 1024;
    let mut pos = total;
    let mut buf = vec![0u8; WIN as usize];
    while pos > 0 {
        let back = pos.min(WIN);
        pos -= back;
        reader.seek(SeekFrom::Start(pos))?;
        let n = reader.read(&mut buf[..back as usize])?;
        for i in (0..n).rev() {
            if buf[i] != 0xFF {
                return Ok(pos + i as u64 + 1);
            }
        }
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Auto-rename — uses deep verify to figure out a canonical name.
// ---------------------------------------------------------------------------

pub fn auto_rename(
    source: &Path,
    keys: Option<&KeySet>,
    dry_run: bool,
) -> AppResult<ConvertResult> {
    use super::deep_verify;
    use super::{detect_kind, pfs0, FileKind};
    let start = std::time::Instant::now();

    let kind = detect_kind(source)?;
    if !matches!(kind, FileKind::Nsp | FileKind::Xci) {
        return Err(AppError::UnsupportedFormat(
            "auto-rename only supports NSP and XCI".into(),
        ));
    }
    let keys = keys.ok_or(AppError::KeysNotLoaded)?;

    // Enumerate NCAs inside the container so deep_verify can find the Meta NCA.
    let mut nca_refs: Vec<(String, u64, u64)> = Vec::new();
    match kind {
        FileKind::Nsp => {
            let mut f = File::open(source)?;
            let pfs = pfs0::read_pfs0(&mut f, 0)?;
            for e in &pfs.entries {
                if e.name.to_ascii_lowercase().ends_with(".nca") {
                    nca_refs.push((e.name.clone(), e.data_offset, e.size));
                }
            }
        }
        FileKind::Xci => {
            let mut f = File::open(source)?;
            let xci = hfs0::read_xci(&mut f)?;
            if let Some(secure) = xci.partitions.iter().find(|p| p.name == "secure") {
                for e in &secure.entries {
                    if e.name.to_ascii_lowercase().ends_with(".nca") {
                        nca_refs.push((e.name.clone(), e.data_offset, e.size));
                    }
                }
            }
        }
        _ => unreachable!(),
    }

    let refs: Vec<deep_verify::NcaRef> = nca_refs
        .iter()
        .map(|(name, offset, size)| deep_verify::NcaRef {
            path: source,
            name: name.clone(),
            offset: *offset,
            size: *size,
        })
        .collect();
    let mut dummy_reports = vec![];
    let report = deep_verify::run_deep_verify(
        source,
        &refs,
        &mut dummy_reports,
        keys,
        // TODO: surface tickets to convert too; for now untested on
        // title-rights NCAs. Pass None so behavior is unchanged.
        None,
        &|_p| {},
        0.0,
        0.0,
    );
    let title = report.title.ok_or_else(|| {
        AppError::Other("could not resolve title info (no CNMT parsed)".into())
    })?;

    let extension = match kind {
        FileKind::Nsp => "nsp",
        FileKind::Xci => "xci",
        _ => "bin",
    };
    let name = canonical_filename(&title, extension);
    let parent = source.parent().unwrap_or(Path::new("."));
    let target = parent.join(&name);

    let mut notes = Vec::new();
    let output_path = if dry_run || target == source {
        notes.push(format!("proposed: {}", name));
        source.to_path_buf()
    } else if target.exists() {
        let alt_target = unique_output(parent, &name)?;
        std::fs::rename(source, &alt_target)?;
        alt_target
    } else {
        std::fs::rename(source, &target)?;
        target
    };

    let input_size = std::fs::metadata(&output_path)?.len();
    Ok(ConvertResult {
        op: ConvertOp::AutoRename,
        source_path: source.to_string_lossy().into_owned(),
        output_path: output_path.to_string_lossy().into_owned(),
        input_size,
        output_size: input_size,
        entries_written: 0,
        duration_ms: start.elapsed().as_millis() as u64,
        notes,
    })
}

fn canonical_filename(t: &super::TitleInfo, ext: &str) -> String {
    let base = t
        .title_name
        .as_deref()
        .unwrap_or("Unknown")
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect::<String>();
    let suffix = match t.meta_type.as_str() {
        "Patch" => "[UPD]",
        "AddOnContent" => "[DLC]",
        _ => "",
    };
    format!(
        "{base} {suffix}[{id}][v{ver}].{ext}",
        base = base.trim(),
        suffix = suffix,
        id = t.title_id,
        ver = t.title_version_raw,
        ext = ext,
    )
    .replace("  ", " ")
}

// ---------------------------------------------------------------------------
// NSZ -> NSP decompression
// ---------------------------------------------------------------------------

/// Decompress an NSZ into an NSP in `output_dir`. Every NCZ entry is
/// streamed through a zstd decoder, re-encrypted with its embedded
/// crypto material, and written as a regular NCA inside the resulting
/// PFS0. Non-NCZ entries (`.tik`, `.cert`, `.xml`, `.cnmt.nca`, ...) are
/// copied byte-for-byte from the source.
pub fn nsz_to_nsp<F>(
    source: &Path,
    output_dir: &Path,
    progress: &F,
) -> AppResult<ConvertResult>
where
    F: Fn(f32) + Send + Sync,
{
    let start = std::time::Instant::now();
    let input_size = std::fs::metadata(source)?.len();

    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("decompressed");
    let out_path = unique_output(output_dir, &format!("{stem}.nsp"))?;

    let stats = super::nsz::decompress_nsz_to_nsp(source, &out_path, progress)?;

    Ok(ConvertResult {
        op: ConvertOp::NszDecompress,
        source_path: source.to_string_lossy().into_owned(),
        output_path: out_path.to_string_lossy().into_owned(),
        input_size,
        output_size: stats.output_size,
        entries_written: stats.ncas_decompressed,
        duration_ms: start.elapsed().as_millis() as u64,
        notes: vec![format!(
            "decompressed {} NCZ \u{2192} NCA",
            stats.ncas_decompressed
        )],
    })
}

/// XCZ decompression. XCZ is an XCI whose secure partition contains NCZ
/// files instead of NCA. For the first pass we rebuild the secure
/// partition as a regular PFS0 NSP instead of a full XCI (re-writing the
/// XCI gamecard header + all four HFS0 partitions is planned for a
/// follow-up). Users effectively get the common-case outcome: a
/// decompressed installable container.
pub fn xcz_to_nsp<F>(
    source: &Path,
    output_dir: &Path,
    progress: &F,
) -> AppResult<ConvertResult>
where
    F: Fn(f32) + Send + Sync,
{
    use super::{hfs0, ncz};
    use std::io::{Read, Seek, SeekFrom, Write};

    let start = std::time::Instant::now();
    let input_size = std::fs::metadata(source)?.len();

    let mut input = File::open(source)?;
    let xci = hfs0::read_xci(&mut input)?;
    let secure = xci
        .partitions
        .iter()
        .find(|p| p.name == "secure")
        .ok_or_else(|| AppError::Malformed("XCZ missing 'secure' partition".into()))?;
    if secure.entries.is_empty() {
        return Err(AppError::Malformed("XCZ 'secure' partition is empty".into()));
    }

    // Decompress each .ncz entry to a temp file. Non-ncz entries are copied
    // back as zero-copy Range sources into the output NSP.
    let work_dir = {
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = base.join(format!("nsc-studio-xcz-{nanos:x}"));
        std::fs::create_dir_all(&p)?;
        p
    };

    let total_compressed: u64 = secure.entries.iter().map(|e| e.size).sum();
    let total_compressed_f = total_compressed.max(1) as f32;
    let mut ncz_count = 0usize;
    let mut processed: u64 = 0;

    // Phase 1: decompress every .ncz to a temp .nca and remember the path.
    // Allocating all paths up-front lets us borrow them into Pfs0Source::Range
    // without fighting the borrow checker.
    #[derive(Clone)]
    enum Plan {
        FromSource { offset: u64, size: u64, name: String },
        FromTemp { path: PathBuf, name: String, size: u64 },
    }
    let mut plans: Vec<Plan> = Vec::with_capacity(secure.entries.len());
    for e in &secure.entries {
        let lname = e.name.to_ascii_lowercase();
        if lname.ends_with(".ncz") {
            let ncz_path = work_dir.join(&e.name);
            {
                let mut out = File::create(&ncz_path)?;
                input.seek(SeekFrom::Start(e.data_offset))?;
                let mut remaining = e.size;
                let mut buf = vec![0u8; 1 << 20];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = input.read(&mut buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                    remaining -= n as u64;
                }
            }
            let nca_name = if let Some(stem) = e.name.strip_suffix(".ncz") {
                format!("{stem}.nca")
            } else if let Some(stem) = e.name.strip_suffix(".NCZ") {
                format!("{stem}.nca")
            } else {
                format!("{}.nca", e.name)
            };
            let nca_path = work_dir.join(&nca_name);
            let base = processed;
            ncz::decompress_to_nca(&ncz_path, &nca_path, &|p| {
                progress(((base as f32) + (e.size as f32) * p) / total_compressed_f);
            })?;
            let _ = std::fs::remove_file(&ncz_path);
            processed += e.size;
            let sz = std::fs::metadata(&nca_path)?.len();
            plans.push(Plan::FromTemp {
                path: nca_path,
                name: nca_name,
                size: sz,
            });
            ncz_count += 1;
        } else {
            processed += e.size;
            plans.push(Plan::FromSource {
                offset: e.data_offset,
                size: e.size,
                name: e.name.clone(),
            });
        }
        progress((processed as f32) / total_compressed_f);
    }

    let temp_nca_paths: Vec<PathBuf> = plans
        .iter()
        .filter_map(|p| match p {
            Plan::FromTemp { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();

    let entries: Vec<Pfs0Entry> = plans
        .iter()
        .map(|p| match p {
            Plan::FromSource { offset, size, name } => Pfs0Entry {
                name: name.clone(),
                source: Pfs0Source::Range {
                    path: source,
                    offset: *offset,
                    size: *size,
                },
            },
            Plan::FromTemp { path, name, size } => Pfs0Entry {
                name: name.clone(),
                source: Pfs0Source::Range {
                    path: path.as_path(),
                    offset: 0,
                    size: *size,
                },
            },
        })
        .collect();

    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("decompressed");
    let out_path = unique_output(output_dir, &format!("{stem}.nsp"))?;
    let output_size = write_pfs0(&entries, &out_path, &|p| {
        progress(0.98 + 0.02 * p);
    })?;

    for p in &temp_nca_paths {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_dir(&work_dir);

    progress(1.0);
    Ok(ConvertResult {
        op: ConvertOp::XczDecompress,
        source_path: source.to_string_lossy().into_owned(),
        output_path: out_path.to_string_lossy().into_owned(),
        input_size,
        output_size,
        entries_written: ncz_count,
        duration_ms: start.elapsed().as_millis() as u64,
        notes: vec![
            format!("decompressed {ncz_count} NCZ \u{2192} NCA"),
            "wrote .nsp (XCI rebuild pending)".into(),
        ],
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unique_output(dir: &Path, name: &str) -> AppResult<PathBuf> {
    std::fs::create_dir_all(dir).ok();
    let mut candidate = dir.join(name);
    if !candidate.exists() {
        return Ok(candidate);
    }
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    for n in 1..1000 {
        let alt = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        candidate = dir.join(alt);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(AppError::Other(
        "could not find a free output filename".into(),
    ))
}
