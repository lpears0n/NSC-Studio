//! Deep-verify pipeline — runs *after* the quick per-NCA header check and
//! adds the three checks NSC_BUILDER actually does:
//!
//!   1. Full NCA body hash: SHA-256 each NCA file against the hash declared
//!      in the Meta NCA's CNMT (the Switch equivalent of a TMD).
//!   2. PFS0 HierarchicalSha256 / IVFC hash-tree verification inside every
//!      NCA section.
//!   3. CNMT + NACP parsing for rich title info (TitleID/Name/Publisher/
//!      Version), read out of the Meta + Control NCAs.
//!
//! The functions here are deliberately self-contained and only touch the
//! types in `formats::{cnmt,nacp,nca_body,romfs}`. Orchestration wires them
//! into `VerifyResult`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

use super::cnmt::{Cnmt, CnmtContentType, CnmtMetaType, format_title_version};
use super::nacp::Nacp;
use super::nca_body::{
    FsType, HashInfo, HashType, NcaContext, SectionInfo, verify_ivfc_hash_tree,
    verify_pfs0_hash_tree,
};
use super::nca::NcaVerifyReport;
use super::pfs0;
use super::romfs::RomFsView;
use super::ticket::TitleKeyDb;

#[derive(Serialize, Clone, Debug)]
pub struct TitleInfo {
    pub title_id: String,
    pub base_title_id: Option<String>,
    pub meta_type: String,
    pub title_version_raw: u32,
    pub title_version: String,
    pub title_name: Option<String>,
    pub publisher: Option<String>,
    pub display_version: Option<String>,
    pub content_count: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct DeepVerifyReport {
    pub title: Option<TitleInfo>,
    /// Name of the Meta NCA (.cnmt.nca) we parsed, if any.
    pub meta_nca: Option<String>,
    /// Errors/notes produced by the deep pass (CNMT parse failure, etc.)
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

/// Represents a single NCA embedded in a container, prior to deep verify.
pub struct NcaRef<'a> {
    pub path: &'a Path,
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

/// Runs deep verify across all NCAs and mutates `ncas` in place, filling in
/// `content_hash_valid` and `hash_tree_valid` fields.
/// Orchestrate the deep verification pass. The `reports` slice is updated
/// in-place (per-NCA `content_hash_valid`/`hash_tree_valid` flags) so the UI
/// surfaces results without another round trip.
#[allow(clippy::too_many_arguments)]
pub fn run_deep_verify<F>(
    _container_path: &Path,
    ncas_in_container: &[NcaRef<'_>],
    reports: &mut [NcaVerifyReport],
    keys: &KeySet,
    tickets: Option<&TitleKeyDb>,
    progress: &F,
    progress_base: f32,
    progress_span: f32,
) -> DeepVerifyReport
where
    F: Fn(f32) + Send + Sync,
{
    use crate::debug_log::log;
    log(
        "deep_verify",
        format!(
            "run_deep_verify start: container={} ncas={} report_count={} tickets={}",
            _container_path.display(),
            ncas_in_container.len(),
            reports.len(),
            tickets.map(|t| t.len()).unwrap_or(0)
        ),
    );
    let mut out = DeepVerifyReport {
        title: None,
        meta_nca: None,
        errors: Vec::new(),
        notes: Vec::new(),
    };

    // Map file_name → index in reports so we can update by name.
    let mut idx_by_name: HashMap<String, usize> = HashMap::new();
    for (i, r) in reports.iter().enumerate() {
        idx_by_name.insert(r.file_name.to_ascii_lowercase(), i);
    }

    // --- 1. Find the Meta NCA ---
    let meta = ncas_in_container
        .iter()
        .find(|n| n.name.to_ascii_lowercase().ends_with(".cnmt.nca"))
        .or_else(|| {
            // Fallback: any NCA whose decrypted content_type is Meta.
            ncas_in_container.iter().find(|n| {
                NcaContext::open_with_tickets(n.path, n.offset, n.size, keys, tickets)
                    .map(|c| c.content_type == 1)
                    .unwrap_or(false)
            })
        });

    let Some(meta) = meta else {
        out.notes
            .push("no Meta (.cnmt.nca) found — skipping CNMT-based deep verify".into());
        return out;
    };
    out.meta_nca = Some(meta.name.clone());

    // --- 2. Parse CNMT from the Meta NCA's PFS0 section ---
    // Also returns the CTR byte-ordering convention that actually decrypted
    // this container, so subsequent NCA reads use the same one.
    let (cnmt, pfs0_tree_ok, ctr_convention) =
        match load_cnmt_from_meta(meta.path, meta.offset, meta.size, keys, tickets) {
            Ok(v) => v,
            Err(e) => {
                out.errors.push(format!("CNMT load failed: {e}"));
                return out;
            }
        };
    out.notes.push(format!(
        "CTR convention detected: {:?} (see debug log for byte-level trace)",
        ctr_convention
    ));

    // Attach PFS0-tree verification result to the Meta NCA's report.
    if let Some(i) = idx_by_name.get(&meta.name.to_ascii_lowercase()) {
        reports[*i].hash_tree_valid = Some(pfs0_tree_ok);
        if !pfs0_tree_ok {
            reports[*i]
                .errors
                .push("Meta NCA PFS0 hash-tree mismatch".into());
        }
    }

    // --- 3. Full body-hash each NCA against CNMT ---
    let total = ncas_in_container.len().max(1);
    for (step, n) in ncas_in_container.iter().enumerate() {
        let Some(idx) = idx_by_name.get(&n.name.to_ascii_lowercase()) else {
            continue;
        };
        // Locate CNMT entry by NCA ID (filename before .nca, first 16 bytes hex).
        let file_nca_id_hex = nca_id_from_filename(&n.name);
        let matched = cnmt.content_entries.iter().find(|e| {
            file_nca_id_hex
                .as_ref()
                .map(|h| h.eq_ignore_ascii_case(&e.nca_id_hex()))
                .unwrap_or(false)
        });

        match matched {
            Some(entry) => {
                match sha256_of_file_range(n.path, n.offset, n.size) {
                    Ok(got) => {
                        let ok = got == entry.hash;
                        reports[*idx].content_hash_valid = Some(ok);
                        if !ok {
                            reports[*idx].errors.push(format!(
                                "CNMT content hash mismatch: expected {}, got {}",
                                hex::encode(entry.hash),
                                hex::encode(got)
                            ));
                        }
                    }
                    Err(e) => {
                        reports[*idx]
                            .errors
                            .push(format!("hash compute failed: {e}"));
                        reports[*idx].content_hash_valid = Some(false);
                    }
                }
            }
            None => {
                // Meta NCA won't appear in its own CNMT list; that's fine.
                if !n.name.to_ascii_lowercase().ends_with(".cnmt.nca") {
                    reports[*idx]
                        .notes
                        .push("NCA not listed in CNMT content table".into());
                    reports[*idx].content_hash_valid = Some(false);
                }
            }
        }

        // --- 4. Per-NCA hash-tree verify (PFS0 and/or IVFC) ---
        match verify_nca_hash_trees(
            n.path,
            n.offset,
            n.size,
            keys,
            tickets,
            ctr_convention,
        ) {
            Ok(outcome) => {
                if let Some(ok) = outcome.verdict {
                    let existing = reports[*idx].hash_tree_valid.unwrap_or(true);
                    reports[*idx].hash_tree_valid = Some(existing && ok);
                }
                // Surface per-section skip reasons and per-section errors so
                // the UI can explain *why* a section didn't verify instead
                // of reporting a generic failure.
                reports[*idx].notes.extend(outcome.notes);
                reports[*idx].errors.extend(outcome.errors);
            }
            Err(e) => {
                reports[*idx]
                    .notes
                    .push(format!("hash-tree check skipped: {e}"));
            }
        }

        let done = (step + 1) as f32 / total as f32;
        progress(progress_base + progress_span * done);
    }

    // --- 5. NACP from Control NCA for rich title info ---
    let control = ncas_in_container.iter().find(|n| {
        // Prefer the NCA the CNMT declares as Control.
        cnmt.content_entries
            .iter()
            .any(|e| {
                e.content_type == CnmtContentType::Control
                    && nca_id_from_filename(&n.name)
                        .as_ref()
                        .map(|h| h.eq_ignore_ascii_case(&e.nca_id_hex()))
                        .unwrap_or(false)
            })
    });
    let nacp = control.and_then(|c| {
        match load_nacp_from_control(
            c.path,
            c.offset,
            c.size,
            keys,
            tickets,
            ctr_convention,
        ) {
            Ok(n) => Some(n),
            Err(e) => {
                out.notes
                    .push(format!("NACP read failed from {}: {e}", c.name));
                None
            }
        }
    });

    // --- 6. Build TitleInfo ---
    let base_id = match cnmt.meta_type {
        CnmtMetaType::Patch | CnmtMetaType::AddOnContent => cnmt.application_id,
        _ => {
            // Application: base_id is itself. AddOn's application_id is the base app.
            Some(cnmt.title_id)
        }
    };
    out.title = Some(TitleInfo {
        title_id: format!("{:016X}", cnmt.title_id),
        base_title_id: base_id.map(|id| format!("{:016X}", id)),
        meta_type: format!("{:?}", cnmt.meta_type),
        title_version_raw: cnmt.title_version,
        title_version: format_title_version(cnmt.title_version),
        title_name: nacp.as_ref().and_then(|n| n.title.clone()),
        publisher: nacp.as_ref().and_then(|n| n.publisher.clone()),
        display_version: nacp.as_ref().and_then(|n| n.display_version.clone()),
        content_count: cnmt.content_entries.len(),
    });

    out
}

/// Best-effort quick parse of CNMT (+ NACP if available) to produce a
/// `TitleInfo` for a container. Used by Compare mode and other surfaces
/// that need title metadata without paying for a full deep verify pass
/// (no hash-tree walking, no full body hashing). Returns `Ok(None)` if
/// the container has no Meta NCA.
pub fn load_title_info_quick(
    ncas_in_container: &[NcaRef<'_>],
    keys: &KeySet,
    tickets: Option<&TitleKeyDb>,
) -> AppResult<Option<TitleInfo>> {
    let meta = ncas_in_container
        .iter()
        .find(|n| n.name.to_ascii_lowercase().ends_with(".cnmt.nca"))
        .or_else(|| {
            ncas_in_container.iter().find(|n| {
                NcaContext::open_with_tickets(n.path, n.offset, n.size, keys, tickets)
                    .map(|c| c.content_type == 1)
                    .unwrap_or(false)
            })
        });

    let Some(meta) = meta else { return Ok(None) };

    let (cnmt, _tree_ok, ctr_convention) =
        load_cnmt_from_meta(meta.path, meta.offset, meta.size, keys, tickets)?;

    let control = ncas_in_container.iter().find(|n| {
        cnmt.content_entries.iter().any(|e| {
            e.content_type == CnmtContentType::Control
                && nca_id_from_filename(&n.name)
                    .as_ref()
                    .map(|h| h.eq_ignore_ascii_case(&e.nca_id_hex()))
                    .unwrap_or(false)
        })
    });
    let nacp = control.and_then(|c| {
        load_nacp_from_control(
            c.path,
            c.offset,
            c.size,
            keys,
            tickets,
            ctr_convention,
        )
        .ok()
    });

    let base_id = match cnmt.meta_type {
        CnmtMetaType::Patch | CnmtMetaType::AddOnContent => cnmt.application_id,
        _ => Some(cnmt.title_id),
    };

    Ok(Some(TitleInfo {
        title_id: format!("{:016X}", cnmt.title_id),
        base_title_id: base_id.map(|id| format!("{:016X}", id)),
        meta_type: format!("{:?}", cnmt.meta_type),
        title_version_raw: cnmt.title_version,
        title_version: format_title_version(cnmt.title_version),
        title_name: nacp.as_ref().and_then(|n| n.title.clone()),
        publisher: nacp.as_ref().and_then(|n| n.publisher.clone()),
        display_version: nacp.as_ref().and_then(|n| n.display_version.clone()),
        content_count: cnmt.content_entries.len(),
    }))
}

// ---------------------------------------------------------------------------
// Meta NCA → CNMT
// ---------------------------------------------------------------------------

fn load_cnmt_from_meta(
    path: &Path,
    offset: u64,
    size: u64,
    keys: &KeySet,
    tickets: Option<&TitleKeyDb>,
) -> AppResult<(Cnmt, bool, super::nca_body::CtrConvention)> {
    use super::nca_body::CtrConvention;
    use crate::debug_log::{log, log_path_display};

    let mut ctx = NcaContext::open_with_tickets(path, offset, size, keys, tickets)?;
    let section = ctx
        .find_section(FsType::PartitionFs)
        .cloned()
        .ok_or_else(|| AppError::Malformed("Meta NCA has no PFS0 section".into()))?;

    log(
        "deep_verify",
        format!(
            "Meta NCA opened: file={} offset={:#x} size={:#x} content_type={} mkey_rev={} has_rights_id={} enc_type={:?} section_ctr_raw={:02X?}",
            path.display(),
            offset,
            size,
            ctx.content_type,
            ctx.master_key_rev,
            ctx.has_rights_id,
            section.fs_header.encryption_type,
            section.fs_header.section_ctr,
        ),
    );
    if let Some(k) = ctx.body_key_ctr.as_ref() {
        let k_hash: [u8; 32] =
            sha2::Sha256::digest(k).into();
        log(
            "deep_verify",
            format!("body_key_ctr sha256[0..8]={:02X?}", &k_hash[..8]),
        );
    } else {
        log("deep_verify", "body_key_ctr = None");
    }

    let (pfs0_off, pfs0_size) = match &section.fs_header.hash_info {
        HashInfo::Pfs0(info) => (info.pfs0_offset, info.pfs0_size),
        _ => (0u64, section.size),
    };
    log(
        "deep_verify",
        format!(
            "PFS0 section: abs_offset={:#x} nca_rel_offset={:#x} sec_size={:#x} pfs0_off={:#x} pfs0_size={:#x}",
            section.abs_offset, section.nca_rel_offset, section.size, pfs0_off, pfs0_size
        ),
    );

    // Try the LibHac convention (reversed) first, then the hactool/nxdumptool
    // convention (raw). Accept whichever yields PFS0 magic at byte 0. This
    // also handles the edge case where both happen to match (extremely
    // unlikely given random keystreams).
    let mut convention = CtrConvention::Reversed;
    ctx.ctr_convention = convention;
    let mut pfs0_bytes = ctx.read_section(&section, pfs0_off, pfs0_size)?;
    let head_reversed: &[u8] = &pfs0_bytes[..pfs0_bytes.len().min(16)];
    log(
        "deep_verify",
        format!(
            "Reversed CTR: first {} bytes of decrypted PFS0 = {:02X?}",
            head_reversed.len(),
            head_reversed
        ),
    );
    let head_reversed_vec: Vec<u8> = head_reversed.to_vec();

    if !pfs0_bytes.starts_with(b"PFS0") {
        convention = CtrConvention::Raw;
        ctx.ctr_convention = convention;
        let raw_bytes = ctx.read_section(&section, pfs0_off, pfs0_size)?;
        let head_raw: &[u8] = &raw_bytes[..raw_bytes.len().min(16)];
        log(
            "deep_verify",
            format!(
                "Raw CTR: first {} bytes of decrypted PFS0 = {:02X?}",
                head_raw.len(),
                head_raw
            ),
        );
        let head_raw_vec: Vec<u8> = head_raw.to_vec();
        if raw_bytes.starts_with(b"PFS0") {
            log("deep_verify", "convention = Raw (hactool/nxdumptool)");
            pfs0_bytes = raw_bytes;
        } else {
            log(
                "deep_verify",
                "FATAL: neither CTR convention produced PFS0 magic.",
            );
            return Err(AppError::Malformed(format!(
                "CNMT decrypt produced non-PFS0 output under BOTH CTR byte \
                 orderings. Reversed={:02X?} Raw={:02X?}. See debug log at {}.",
                head_reversed_vec,
                head_raw_vec,
                log_path_display()
            )));
        }
    } else {
        log("deep_verify", "convention = Reversed (LibHac)");
    }

    // Verify PFS0 hash tree AFTER we know the right CTR convention.
    let mut tree_ok = true;
    if let HashInfo::Pfs0(info) = section.fs_header.hash_info.clone() {
        tree_ok = verify_pfs0_hash_tree(&mut ctx, &section, &info).unwrap_or(false);
    }

    let mut cursor = std::io::Cursor::new(&pfs0_bytes);
    let pfs = pfs0::read_pfs0(&mut cursor, 0)?;
    let cnmt_entry = pfs
        .entries
        .iter()
        .find(|e| e.name.to_ascii_lowercase().ends_with(".cnmt"))
        .ok_or_else(|| AppError::Malformed("no .cnmt in Meta NCA PFS0".into()))?;

    let start = cnmt_entry.data_offset as usize;
    let end = start + cnmt_entry.size as usize;
    if end > pfs0_bytes.len() {
        return Err(AppError::Malformed(format!(
            "CNMT entry out of bounds: {start}..{end} vs {}",
            pfs0_bytes.len()
        )));
    }
    let cnmt = Cnmt::parse(&pfs0_bytes[start..end])?;
    Ok((cnmt, tree_ok, convention))
}

// ---------------------------------------------------------------------------
// Control NCA → NACP
// ---------------------------------------------------------------------------

fn load_nacp_from_control(
    path: &Path,
    offset: u64,
    size: u64,
    keys: &KeySet,
    tickets: Option<&TitleKeyDb>,
    convention: super::nca_body::CtrConvention,
) -> AppResult<Nacp> {
    let mut ctx = NcaContext::open_with_tickets(path, offset, size, keys, tickets)?;
    ctx.ctr_convention = convention;
    let section = ctx
        .find_section(FsType::RomFs)
        .cloned()
        .ok_or_else(|| AppError::Malformed("Control NCA has no RomFs section".into()))?;

    // RomFs image lives after the IVFC hash tree. We find it as the last
    // IVFC level (the data level).
    let image_base = match &section.fs_header.hash_info {
        HashInfo::Ivfc(info) => info
            .levels
            .last()
            .map(|l| l.logical_offset)
            .unwrap_or(0),
        _ => 0,
    };

    crate::debug_log::log(
        "nacp",
        format!(
            "control nca={} section_size={} image_base=0x{:x}",
            path.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            section.size,
            image_base,
        ),
    );

    let romfs = RomFsView::load(&mut ctx, &section, image_base)?;
    crate::debug_log::log(
        "nacp",
        format!(
            "romfs dir_table_off=0x{:x} dir_table_size=0x{:x} file_table_off=0x{:x} file_table_size=0x{:x} file_data_off=0x{:x}",
            romfs.header.dir_table_offset,
            romfs.header.dir_table_size,
            romfs.header.file_table_offset,
            romfs.header.file_table_size,
            romfs.header.file_data_offset,
        ),
    );

    let (nacp_off, nacp_size) = romfs
        .lookup_file("/control.nacp")
        .ok_or_else(|| AppError::Malformed("control.nacp not found in Control NCA".into()))?;

    crate::debug_log::log(
        "nacp",
        format!("found control.nacp at offset=0x{:x} size=0x{:x}", nacp_off, nacp_size),
    );

    const MAX_NACP: u64 = 512 * 1024;
    let read_size = nacp_size.min(MAX_NACP);
    let buf = ctx.read_section(&section, nacp_off, read_size)?;
    Ok(Nacp::parse(&buf))
}

// ---------------------------------------------------------------------------
// Per-NCA hash-tree verification
// ---------------------------------------------------------------------------

/// Outcome of verifying one NCA's hashing sections.
pub struct HashTreeOutcome {
    /// Overall verdict for the NCA's hash trees:
    /// - `Some(true)`  — every checked section passed.
    /// - `Some(false)` — at least one section failed integrity.
    /// - `None`        — nothing to check (or every applicable section was
    ///   skipped for a legitimate reason, e.g. sparse).
    pub verdict: Option<bool>,
    /// Human-readable notes for sections that were skipped with a known
    /// reason (sparse / compressed / IVFC budget / layout overflow /
    /// unsupported encryption). Caller should append to the NCA report's
    /// `notes` so the UI surfaces *why*.
    pub notes: Vec<String>,
    /// Human-readable errors for sections that failed integrity or could not
    /// be read despite the format saying they should. Caller should append
    /// to the NCA report's `errors`.
    pub errors: Vec<String>,
}

/// Inspect a section and return a skip reason if we know we can't verify it
/// — either because Nintendo's bucket-tree backed storage (sparse /
/// compression) is in use, or because the declared IVFC tree doesn't fit
/// within the declared section extent (which would make every read past
/// level[i] trip our bounds check).
fn section_skip_reason(section: &SectionInfo) -> Option<String> {
    use super::nca_body::HashInfo;
    if section.fs_header.has_sparse {
        return Some(format!(
            "section {}: skipped hash-tree check (sparse storage — logical size \
             differs from on-disk media extent; bucket-tree decode not \
             implemented)",
            section.index
        ));
    }
    if section.fs_header.has_compression {
        return Some(format!(
            "section {}: skipped hash-tree check (compressed storage — \
             bucket-tree decode not implemented)",
            section.index
        ));
    }
    if let HashInfo::Ivfc(info) = &section.fs_header.hash_info {
        // Total span of the IVFC tree is `level[5].logical_offset +
        // level[5].size`, block-aligned. If the declared section size can't
        // even hold the level array, no plain-reads verification is possible
        // (the NCA almost certainly uses sparse / indirect storage the
        // caller can't decode).
        if let Some(last) = info.levels.last() {
            let block = last.block_size.max(1) as u64;
            let end_raw = last.logical_offset.saturating_add(last.size);
            let end_aligned = end_raw.div_ceil(block) * block;
            if end_aligned > section.size {
                return Some(format!(
                    "section {}: skipped hash-tree check (IVFC tree spans \
                     0x{:x} bytes but section is only 0x{:x}; likely \
                     sparse/indirect storage)",
                    section.index, end_aligned, section.size
                ));
            }
        }
    }
    None
}

/// Verify every hashing section of one NCA.
fn verify_nca_hash_trees(
    path: &Path,
    offset: u64,
    size: u64,
    keys: &KeySet,
    tickets: Option<&TitleKeyDb>,
    convention: super::nca_body::CtrConvention,
) -> AppResult<HashTreeOutcome> {
    let mut ctx = NcaContext::open_with_tickets(path, offset, size, keys, tickets)?;
    ctx.ctr_convention = convention;
    let sections: Vec<SectionInfo> = ctx.sections.clone();
    let mut checked = false;
    let mut all_ok = true;
    let mut notes: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for section in &sections {
        // Up-front skip for sections we know we can't verify (sparse,
        // compressed, or declared IVFC tree larger than the section).
        if let Some(reason) = section_skip_reason(section) {
            crate::debug_log::log("deep_verify", format!("skip: {reason}"));
            notes.push(reason);
            continue;
        }
        match section.fs_header.hash_type {
            HashType::HierarchicalSha256 => {
                if let HashInfo::Pfs0(info) = section.fs_header.hash_info.clone() {
                    checked = true;
                    match verify_pfs0_hash_tree(&mut ctx, section, &info) {
                        Ok(true) => {}
                        Ok(false) => {
                            all_ok = false;
                            errors.push(format!(
                                "section {}: PFS0 hash-tree integrity failed",
                                section.index
                            ));
                        }
                        Err(e) => {
                            all_ok = false;
                            errors.push(format!(
                                "section {}: PFS0 hash-tree read failed: {e}",
                                section.index
                            ));
                        }
                    }
                }
            }
            HashType::HierarchicalIntegrity => {
                if let HashInfo::Ivfc(info) = section.fs_header.hash_info.clone() {
                    // IVFC verification can be heavy on large RomFs; guard it
                    // behind a size check so we don't stall on 8 GB games.
                    let total_ivfc: u64 = info.levels.iter().map(|l| l.size).sum();
                    const IVFC_BUDGET: u64 = 1_500_000_000; // 1.5 GB
                    if total_ivfc > IVFC_BUDGET {
                        notes.push(format!(
                            "section {}: skipped IVFC hash-tree check \
                             (0x{:x} bytes > 1.5 GB deep-mode budget)",
                            section.index, total_ivfc
                        ));
                        continue;
                    }
                    checked = true;
                    match verify_ivfc_hash_tree(&mut ctx, section, &info) {
                        Ok(true) => {}
                        Ok(false) => {
                            all_ok = false;
                            errors.push(format!(
                                "section {}: IVFC hash-tree integrity failed",
                                section.index
                            ));
                        }
                        Err(e) => {
                            all_ok = false;
                            errors.push(format!(
                                "section {}: IVFC hash-tree read failed: {e}",
                                section.index
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(HashTreeOutcome {
        verdict: if checked { Some(all_ok) } else { None },
        notes,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn nca_id_from_filename(name: &str) -> Option<String> {
    let stem = name.split('.').next()?;
    if stem.len() == 32 && stem.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(stem.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_of_file_range(
    path: &Path,
    offset: u64,
    size: u64,
) -> AppResult<[u8; 32]> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let d = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    Ok(out)
}
