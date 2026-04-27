pub mod analyze;
pub mod cnmt;
pub mod compare;
pub mod convert;
pub mod deep_verify;
pub mod extract;
pub mod hfs0;
pub mod nacp;
pub mod nca;
pub mod nca_body;
mod nca_constants;
pub mod ncz;
pub mod nsz;
pub mod pfs0;
pub mod pfs0_build;
pub mod romfs;
pub mod ticket;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

pub use deep_verify::TitleInfo;
pub use nca::NcaVerifyReport;

use ticket::{Ticket, TitleKeyDb};

#[derive(Serialize, Clone, Debug)]
pub struct ContainerEntry {
    pub name: String,
    pub size: u64,
    pub offset: u64,
    pub sha256_first_200: Option<String>,
    pub sha256_match: Option<bool>,
}

#[derive(Serialize, Clone, Debug)]
pub struct VerifyResult {
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub valid: bool,
    pub duration_ms: u64,
    pub entries: Vec<ContainerEntry>,
    pub ncas: Vec<NcaVerifyReport>,
    pub structural_errors: Vec<String>,
    /// Whether deep verify (CNMT + body hash + hash-tree + NACP) was run.
    pub deep: bool,
    /// Rich title info parsed out of CNMT + NACP (deep verify only).
    pub title: Option<TitleInfo>,
    /// Notes from the deep pass (missing Meta, skipped IVFC on large RomFs, ...)
    pub deep_notes: Vec<String>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    Nsp,
    Xci,
    Nca,
    Nsz,
    Xcz,
    Unknown,
}

pub fn detect_kind(path: &Path) -> AppResult<FileKind> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 0x200];
    let n = f.read(&mut buf)?;
    if n < 4 {
        return Ok(FileKind::Unknown);
    }
    if &buf[0..4] == b"PFS0" {
        return Ok(FileKind::Nsp);
    }
    if &buf[0..4] == b"HFS0" {
        return Ok(FileKind::Xci);
    }
    if n >= 0x200 && &buf[0x100..0x104] == b"HEAD" {
        return Ok(FileKind::Xci);
    }
    // NCA: magic is at offset 0x200 in the *decrypted* header. Distinguish by
    // extension since the header is encrypted with XTS.
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let ext = ext.to_ascii_lowercase();
        match ext.as_str() {
            "nca" => return Ok(FileKind::Nca),
            "ncz" => return Ok(FileKind::Nca), // NCZ body varies; header is still NCA
            "nsp" | "nsx" => return Ok(FileKind::Nsp),
            "nsz" => return Ok(FileKind::Nsz),
            "xci" => return Ok(FileKind::Xci),
            "xcz" => return Ok(FileKind::Xcz),
            _ => {}
        }
    }
    Ok(FileKind::Unknown)
}

pub fn verify_path<F>(
    path: &Path,
    keys: Option<&KeySet>,
    deep: bool,
    progress: &F,
) -> AppResult<VerifyResult>
where
    F: Fn(f32) + Send + Sync,
{
    let kind = detect_kind(path)?;
    let size = std::fs::metadata(path)?.len();
    let start = std::time::Instant::now();
    progress(0.02);

    let mut structural_errors: Vec<String> = Vec::new();
    let mut entries: Vec<ContainerEntry> = Vec::new();
    let mut ncas: Vec<NcaVerifyReport> = Vec::new();
    // Collect (name, absolute_offset, size) for every NCA so deep verify can
    // iterate the container without re-parsing.
    let mut nca_refs: Vec<(String, u64, u64)> = Vec::new();
    // Title keys derived from any .tik files in the container. Populated
    // below during NSP / XCI parsing; used by deep verify to decrypt
    // title-rights NCAs.
    let mut title_keys = TitleKeyDb::new();

    // Reserve progress budgets: 0.02 warmup, then up to 0.45 for the quick
    // header verify pass, and 0.50 for deep verify (if enabled), ending at 1.0.
    let quick_end: f32 = if deep { 0.45 } else { 0.95 };

    match kind {
        FileKind::Nsp => {
            let mut f = File::open(path)?;
            match pfs0::read_pfs0(&mut f, 0) {
                Ok(pfs) => {
                    for e in &pfs.entries {
                        entries.push(ContainerEntry {
                            name: e.name.clone(),
                            size: e.size,
                            offset: e.data_offset,
                            sha256_first_200: None,
                            sha256_match: None,
                        });
                    }

                    let total_ncas = pfs
                        .entries
                        .iter()
                        .filter(|e| e.name.to_ascii_lowercase().ends_with(".nca"))
                        .count()
                        .max(1);
                    let mut done = 0usize;

                    // Pass 1: collect tickets so NCA decryption has title keys ready.
                    if let Some(ks) = keys {
                        for e in &pfs.entries {
                            if e.name.to_ascii_lowercase().ends_with(".tik") {
                                if let Some(t) = load_ticket_from_container(
                                    path, e.data_offset, e.size, ks,
                                ) {
                                    title_keys.insert(t.0, t.1);
                                }
                            }
                        }
                    }

                    for e in &pfs.entries {
                        let lname = e.name.to_ascii_lowercase();
                        if lname.ends_with(".nca") {
                            match nca::verify_nca_embedded(
                                path,
                                &e.name,
                                e.data_offset,
                                e.size,
                                keys,
                            ) {
                                Ok(r) => ncas.push(r),
                                Err(err) => ncas.push(nca::error_report(
                                    &e.name,
                                    e.size,
                                    format!("verify error: {err}"),
                                )),
                            }
                            nca_refs.push((e.name.clone(), e.data_offset, e.size));
                            done += 1;
                            progress(
                                0.05
                                    + (quick_end - 0.05)
                                        * (done as f32 / total_ncas as f32),
                            );
                        }
                    }
                }
                Err(err) => {
                    structural_errors.push(format!("PFS0 parse error: {err}"));
                }
            }
        }
        FileKind::Xci => {
            let mut f = File::open(path)?;
            match hfs0::read_xci(&mut f) {
                Ok(xci) => {
                    for p in &xci.partitions {
                        for e in &p.entries {
                            entries.push(ContainerEntry {
                                name: format!("{}/{}", p.name, e.name),
                                size: e.size,
                                offset: e.data_offset,
                                sha256_first_200: Some(hex::encode(e.hash)),
                                sha256_match: Some(e.hash_ok),
                            });
                        }
                    }

                    if let Some(secure) = xci.partitions.iter().find(|p| p.name == "secure") {
                        let total_ncas = secure
                            .entries
                            .iter()
                            .filter(|e| e.name.to_ascii_lowercase().ends_with(".nca"))
                            .count()
                            .max(1);
                        let mut done = 0usize;

                        // Pass 1: tickets (rare in retail XCIs, but may appear).
                        if let Some(ks) = keys {
                            for e in &secure.entries {
                                if e.name.to_ascii_lowercase().ends_with(".tik") {
                                    if let Some(t) = load_ticket_from_container(
                                        path, e.data_offset, e.size, ks,
                                    ) {
                                        title_keys.insert(t.0, t.1);
                                    }
                                }
                            }
                        }

                        for e in &secure.entries {
                            let lname = e.name.to_ascii_lowercase();
                            if lname.ends_with(".nca") {
                                match nca::verify_nca_embedded(
                                    path,
                                    &e.name,
                                    e.data_offset,
                                    e.size,
                                    keys,
                                ) {
                                    Ok(r) => ncas.push(r),
                                    Err(err) => ncas.push(nca::error_report(
                                        &e.name,
                                        e.size,
                                        format!("verify error: {err}"),
                                    )),
                                }
                                nca_refs.push((e.name.clone(), e.data_offset, e.size));
                                done += 1;
                                progress(
                                    0.05
                                        + (quick_end - 0.05)
                                            * (done as f32 / total_ncas as f32),
                                );
                            }
                        }
                    } else {
                        structural_errors
                            .push("XCI missing 'secure' partition".to_string());
                    }
                }
                Err(err) => {
                    structural_errors.push(format!("XCI parse error: {err}"));
                }
            }
        }
        FileKind::Nca => {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("(nca)")
                .to_string();
            match nca::verify_nca_embedded(path, &name, 0, size, keys) {
                Ok(r) => ncas.push(r),
                Err(err) => ncas.push(nca::error_report(
                    &name,
                    size,
                    format!("verify error: {err}"),
                )),
            }
            nca_refs.push((name, 0, size));
            progress(quick_end);
        }
        FileKind::Nsz | FileKind::Xcz => {
            return Err(AppError::UnsupportedFormat(format!(
                "{:?} (zstd-compressed) is not yet supported. Decompress to \
                 .nsp/.xci with NSZ or nxdumptool and re-open here.",
                kind
            )));
        }
        FileKind::Unknown => {
            return Err(AppError::UnsupportedFormat(
                path.extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("(no extension)")
                    .to_string(),
            ));
        }
    }

    // ---- Deep verify: CNMT + full body hash + hash-tree + NACP ----
    let mut title: Option<TitleInfo> = None;
    let mut deep_notes: Vec<String> = Vec::new();
    let mut deep_had_fatal_error = false;
    if deep {
        if let Some(keys) = keys {
            let refs: Vec<deep_verify::NcaRef> = nca_refs
                .iter()
                .map(|(name, offset, size)| deep_verify::NcaRef {
                    path,
                    name: name.clone(),
                    offset: *offset,
                    size: *size,
                })
                .collect();
            let ticket_db = if title_keys.is_empty() {
                None
            } else {
                Some(&title_keys)
            };
            let report = deep_verify::run_deep_verify(
                path,
                &refs,
                &mut ncas,
                keys,
                ticket_db,
                progress,
                quick_end,
                0.95 - quick_end,
            );
            title = report.title;
            if !report.errors.is_empty() {
                deep_had_fatal_error = true;
            }
            deep_notes.extend(report.errors);
            deep_notes.extend(report.notes);
        } else {
            deep_notes.push("deep verify skipped: keys.txt not loaded".into());
            deep_had_fatal_error = true;
        }
    }

    progress(1.0);

    // An NCA is "valid" if the integrity checks we actually ran all pass.
    // A failed RSA signature (retail pubkey mismatch) is a soft fail: we flag
    // the pill red but still treat the NCA as valid when the rest is sound;
    // users routinely inspect homebrew / CFW / modified content which fails
    // the retail signature check by design. Toggle `strict_sig` if you want
    // the UI to fail hard on signature mismatch.
    let strict_sig = false;
    let overall_valid = structural_errors.is_empty()
        && !ncas.is_empty()
        && !deep_had_fatal_error
        && ncas.iter().all(|n| {
            n.header_hash_valid
                && n.key_area_valid
                && n.errors.is_empty()
                && n.content_hash_valid.unwrap_or(true)
                && n.hash_tree_valid.unwrap_or(true)
                && (!strict_sig
                    || n.header_signature_state == nca::SigState::Valid
                    || n.header_signature_state == nca::SigState::NotChecked)
        })
        && entries.iter().all(|e| e.sha256_match.unwrap_or(true));

    Ok(VerifyResult {
        path: path.to_string_lossy().into_owned(),
        kind,
        size,
        valid: overall_valid,
        duration_ms: start.elapsed().as_millis() as u64,
        entries,
        ncas,
        structural_errors,
        deep,
        title,
        deep_notes,
    })
}

/// Read a ticket file embedded at `offset..offset+size` in `path`, parse it,
/// and return `(rights_id, decrypted_title_key)` if we have the corresponding
/// `titlekek_XX`. Returns `None` for personalized tickets or missing keys.
fn load_ticket_from_container(
    path: &Path,
    offset: u64,
    size: u64,
    keys: &KeySet,
) -> Option<([u8; 16], [u8; 16])> {
    use crate::debug_log::log;
    let read_size = size.min(ticket::TICKET_SIZE as u64);
    if read_size < 0x2B0 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; read_size as usize];
    f.read_exact(&mut buf).ok()?;
    let t = Ticket::parse(&buf).ok()?;
    let key = t.decrypt_title_key(keys);
    log(
        "ticket",
        format!(
            "rights_id={} mkey_rev={} type={} decrypted={}",
            hex::encode(t.rights_id),
            t.master_key_rev,
            t.title_key_type,
            key.is_some()
        ),
    );
    key.map(|k| (t.rights_id, k))
}
