//! Compare two Switch containers (NSP / XCI / NCA) at the entry level.
//!
//! For each side we list the container's PFS0/HFS0 entries, compute SHA-256
//! over each entry's bytes (skipping the hash when sizes already differ),
//! then diff by entry name. CNMT + NACP are parsed best-effort so we can
//! also report a high-level verdict — same title same version but content
//! differs is the strongest tampering signal we can flag without a known-
//! good reference.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};
use crate::keys::KeySet;

use super::deep_verify::{self, NcaRef, TitleInfo};
use super::ticket::{Ticket, TitleKeyDb, TICKET_SIZE};
use super::{detect_kind, hfs0, pfs0, FileKind};

#[derive(Serialize, Clone, Debug)]
pub struct CompareSide {
    pub path: String,
    pub file_name: String,
    pub kind: FileKind,
    pub size: u64,
    pub title: Option<TitleInfo>,
    pub structural_errors: Vec<String>,
    pub entry_count: usize,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompareEntryStatus {
    Identical,
    SizeDiffers,
    HashDiffers,
    OnlyLeft,
    OnlyRight,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryCategory {
    Nca,
    Meta,
    Ticket,
    Cert,
    Xml,
    Image,
    Other,
}

#[derive(Serialize, Clone, Debug)]
pub struct CompareEntry {
    pub name: String,
    pub category: EntryCategory,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_hash: Option<String>,
    pub right_hash: Option<String>,
    pub status: CompareEntryStatus,
}

#[derive(Serialize, Clone, Debug)]
pub struct CompareSummary {
    pub total_unique: usize,
    pub identical: usize,
    pub differing: usize,
    pub only_left: usize,
    pub only_right: usize,
    pub left_total: usize,
    pub right_total: usize,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompareVerdict {
    /// Every entry is byte-identical and entry sets match exactly.
    ByteIdentical,
    /// Same title id + version but content bytes differ. Strong tampering signal.
    SameTitleSameVersionDiffers,
    /// Same base title, different version (e.g. base vs update, two updates).
    SameTitleDifferentVersion,
    /// Different title ids.
    DifferentTitles,
    /// Couldn't parse one or both sides' CNMT — fell back to structural diff.
    Inconclusive,
}

#[derive(Serialize, Clone, Debug)]
pub struct CompareResult {
    pub left: CompareSide,
    pub right: CompareSide,
    pub entries: Vec<CompareEntry>,
    pub summary: CompareSummary,
    pub verdict: CompareVerdict,
    pub duration_ms: u64,
    pub notes: Vec<String>,
}

struct SideEntry {
    name: String,
    offset: u64,
    size: u64,
    category: EntryCategory,
    /// `None` until we actually hash this entry. We skip the hash when the
    /// counterpart on the other side has a different size (verdict is
    /// already known) or when the entry is unique to one side.
    hash: Option<[u8; 32]>,
}

struct SideAnalysis {
    path: PathBuf,
    file_name: String,
    kind: FileKind,
    size: u64,
    entries: Vec<SideEntry>,
    title: Option<TitleInfo>,
    structural_errors: Vec<String>,
}

pub fn compare_paths<F>(
    left: &Path,
    right: &Path,
    keys: Option<&KeySet>,
    progress: &F,
) -> AppResult<CompareResult>
where
    F: Fn(f32) + Send + Sync,
{
    let start = std::time::Instant::now();
    let mut notes: Vec<String> = Vec::new();
    progress(0.01);

    let mut a = analyze_side_lite(left, keys, &mut notes)?;
    progress(0.06);
    let mut b = analyze_side_lite(right, keys, &mut notes)?;
    progress(0.10);

    hash_pairs(&mut a, &mut b, progress, 0.10, 0.85)?;

    let entries = build_diff(&a, &b);
    let summary = summarize(&entries, &a, &b);
    let verdict = compute_verdict(&summary, &a.title, &b.title);

    progress(1.0);

    Ok(CompareResult {
        left: side_descriptor(&a),
        right: side_descriptor(&b),
        entries,
        summary,
        verdict,
        duration_ms: start.elapsed().as_millis() as u64,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Per-side entry listing
// ---------------------------------------------------------------------------

fn analyze_side_lite(
    path: &Path,
    keys: Option<&KeySet>,
    notes: &mut Vec<String>,
) -> AppResult<SideAnalysis> {
    let kind = detect_kind(path)?;
    let size = std::fs::metadata(path)?.len();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("(unknown)")
        .to_string();
    let mut structural_errors: Vec<String> = Vec::new();
    let mut entries: Vec<SideEntry> = Vec::new();
    let mut nca_refs: Vec<(String, u64, u64)> = Vec::new();
    let mut title_keys = TitleKeyDb::new();

    match kind {
        FileKind::Nsp => {
            let mut f = File::open(path)?;
            match pfs0::read_pfs0(&mut f, 0) {
                Ok(pfs) => {
                    if let Some(ks) = keys {
                        for e in &pfs.entries {
                            if e.name.to_ascii_lowercase().ends_with(".tik") {
                                if let Some(t) =
                                    load_ticket(path, e.data_offset, e.size, ks)
                                {
                                    title_keys.insert(t.0, t.1);
                                }
                            }
                        }
                    }
                    for e in &pfs.entries {
                        if e.name.to_ascii_lowercase().ends_with(".nca") {
                            nca_refs.push((e.name.clone(), e.data_offset, e.size));
                        }
                        entries.push(SideEntry {
                            name: e.name.clone(),
                            offset: e.data_offset,
                            size: e.size,
                            category: classify(&e.name),
                            hash: None,
                        });
                    }
                }
                Err(err) => structural_errors.push(format!("PFS0 parse error: {err}")),
            }
        }
        FileKind::Xci => {
            let mut f = File::open(path)?;
            match hfs0::read_xci(&mut f) {
                Ok(xci) => {
                    if let Some(secure) =
                        xci.partitions.iter().find(|p| p.name == "secure")
                    {
                        if let Some(ks) = keys {
                            for e in &secure.entries {
                                if e.name.to_ascii_lowercase().ends_with(".tik") {
                                    if let Some(t) =
                                        load_ticket(path, e.data_offset, e.size, ks)
                                    {
                                        title_keys.insert(t.0, t.1);
                                    }
                                }
                            }
                        }
                        for e in &secure.entries {
                            if e.name.to_ascii_lowercase().ends_with(".nca") {
                                nca_refs.push((e.name.clone(), e.data_offset, e.size));
                            }
                            entries.push(SideEntry {
                                name: e.name.clone(),
                                offset: e.data_offset,
                                size: e.size,
                                category: classify(&e.name),
                                hash: None,
                            });
                        }
                    } else {
                        structural_errors
                            .push("XCI missing 'secure' partition".into());
                    }
                }
                Err(err) => structural_errors.push(format!("XCI parse error: {err}")),
            }
        }
        FileKind::Nca => {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("(nca)")
                .to_string();
            entries.push(SideEntry {
                name: name.clone(),
                offset: 0,
                size,
                category: classify(&name),
                hash: None,
            });
            nca_refs.push((name, 0, size));
        }
        FileKind::Nsz | FileKind::Xcz => {
            return Err(AppError::UnsupportedFormat(format!(
                "{:?} is zstd-compressed; Compare can't diff compressed bytes \
                 directly. Decompress to .nsp/.xci first (Convert tab) and \
                 retry.",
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

    // Best-effort title info (CNMT + NACP). Requires keys.
    let mut title: Option<TitleInfo> = None;
    if let Some(ks) = keys {
        let refs: Vec<NcaRef> = nca_refs
            .iter()
            .map(|(name, offset, size)| NcaRef {
                path,
                name: name.clone(),
                offset: *offset,
                size: *size,
            })
            .collect();
        let tickets = if title_keys.is_empty() {
            None
        } else {
            Some(&title_keys)
        };
        match deep_verify::load_title_info_quick(&refs, ks, tickets) {
            Ok(Some(t)) => title = Some(t),
            Ok(None) => {}
            Err(e) => notes.push(format!("title info ({}): {e}", file_name)),
        }
    } else {
        notes.push(format!(
            "title info skipped for {} (keys.txt not loaded)",
            file_name
        ));
    }

    Ok(SideAnalysis {
        path: path.to_path_buf(),
        file_name,
        kind,
        size,
        entries,
        title,
        structural_errors,
    })
}

fn classify(name: &str) -> EntryCategory {
    let n = name.to_ascii_lowercase();
    if n.ends_with(".cnmt.nca") {
        EntryCategory::Meta
    } else if n.ends_with(".nca") {
        EntryCategory::Nca
    } else if n.ends_with(".tik") {
        EntryCategory::Ticket
    } else if n.ends_with(".cert") {
        EntryCategory::Cert
    } else if n.ends_with(".xml") {
        EntryCategory::Xml
    } else if n.ends_with(".jpg") || n.ends_with(".jpeg") || n.ends_with(".png") {
        EntryCategory::Image
    } else {
        EntryCategory::Other
    }
}

fn load_ticket(
    path: &Path,
    offset: u64,
    size: u64,
    keys: &KeySet,
) -> Option<([u8; 16], [u8; 16])> {
    let read_size = size.min(TICKET_SIZE as u64);
    if read_size < 0x2B0 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; read_size as usize];
    f.read_exact(&mut buf).ok()?;
    let t = Ticket::parse(&buf).ok()?;
    let key = t.decrypt_title_key(keys)?;
    Some((t.rights_id, key))
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// Hash entries that exist in both sides with matching sizes. Entries unique
/// to one side, or with different sizes, are left un-hashed: their status is
/// already determined by structural metadata alone.
fn hash_pairs<F>(
    a: &mut SideAnalysis,
    b: &mut SideAnalysis,
    progress: &F,
    base: f32,
    span: f32,
) -> AppResult<()>
where
    F: Fn(f32) + Send + Sync,
{
    let mut b_by_name: HashMap<String, usize> = HashMap::new();
    for (i, e) in b.entries.iter().enumerate() {
        b_by_name.insert(e.name.to_ascii_lowercase(), i);
    }

    let mut pairs: Vec<(usize, usize, u64)> = Vec::new();
    for (i_a, ea) in a.entries.iter().enumerate() {
        if let Some(&i_b) = b_by_name.get(&ea.name.to_ascii_lowercase()) {
            if b.entries[i_b].size == ea.size {
                pairs.push((i_a, i_b, ea.size));
            }
        }
    }

    let total_bytes: u64 = pairs.iter().map(|(_, _, n)| n.saturating_mul(2)).sum::<u64>().max(1);
    let mut done: u64 = 0;

    for (i_a, i_b, n) in pairs {
        let ea_offset = a.entries[i_a].offset;
        let ha = sha256_range(&a.path, ea_offset, n)?;
        a.entries[i_a].hash = Some(ha);
        done = done.saturating_add(n);
        progress(base + span * (done as f32 / total_bytes as f32));

        let eb_offset = b.entries[i_b].offset;
        let hb = sha256_range(&b.path, eb_offset, n)?;
        b.entries[i_b].hash = Some(hb);
        done = done.saturating_add(n);
        progress(base + span * (done as f32 / total_bytes as f32));
    }

    Ok(())
}

fn sha256_range(path: &Path, offset: u64, size: u64) -> AppResult<[u8; 32]> {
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

// ---------------------------------------------------------------------------
// Diff + verdict
// ---------------------------------------------------------------------------

fn build_diff(a: &SideAnalysis, b: &SideAnalysis) -> Vec<CompareEntry> {
    let mut by_name: BTreeMap<String, (Option<&SideEntry>, Option<&SideEntry>)> =
        BTreeMap::new();
    for e in &a.entries {
        by_name.entry(e.name.clone()).or_insert((None, None)).0 = Some(e);
    }
    for e in &b.entries {
        by_name.entry(e.name.clone()).or_insert((None, None)).1 = Some(e);
    }

    let mut out: Vec<CompareEntry> = Vec::with_capacity(by_name.len());
    for (name, (la, rb)) in by_name {
        let entry = match (la, rb) {
            (Some(l), Some(r)) => {
                let status = if l.size != r.size {
                    CompareEntryStatus::SizeDiffers
                } else if l.hash == r.hash && l.hash.is_some() {
                    CompareEntryStatus::Identical
                } else {
                    CompareEntryStatus::HashDiffers
                };
                CompareEntry {
                    name,
                    category: l.category,
                    left_size: Some(l.size),
                    right_size: Some(r.size),
                    left_hash: l.hash.map(hex::encode),
                    right_hash: r.hash.map(hex::encode),
                    status,
                }
            }
            (Some(l), None) => CompareEntry {
                name,
                category: l.category,
                left_size: Some(l.size),
                right_size: None,
                left_hash: l.hash.map(hex::encode),
                right_hash: None,
                status: CompareEntryStatus::OnlyLeft,
            },
            (None, Some(r)) => CompareEntry {
                name,
                category: r.category,
                left_size: None,
                right_size: Some(r.size),
                left_hash: None,
                right_hash: r.hash.map(hex::encode),
                status: CompareEntryStatus::OnlyRight,
            },
            (None, None) => unreachable!(),
        };
        out.push(entry);
    }

    out.sort_by(|x, y| {
        status_rank(x.status)
            .cmp(&status_rank(y.status))
            .then_with(|| x.name.to_ascii_lowercase().cmp(&y.name.to_ascii_lowercase()))
    });
    out
}

fn status_rank(s: CompareEntryStatus) -> u8 {
    match s {
        CompareEntryStatus::HashDiffers => 0,
        CompareEntryStatus::SizeDiffers => 1,
        CompareEntryStatus::OnlyLeft => 2,
        CompareEntryStatus::OnlyRight => 3,
        CompareEntryStatus::Identical => 4,
    }
}

fn summarize(
    entries: &[CompareEntry],
    a: &SideAnalysis,
    b: &SideAnalysis,
) -> CompareSummary {
    let mut s = CompareSummary {
        total_unique: entries.len(),
        identical: 0,
        differing: 0,
        only_left: 0,
        only_right: 0,
        left_total: a.entries.len(),
        right_total: b.entries.len(),
    };
    for e in entries {
        match e.status {
            CompareEntryStatus::Identical => s.identical += 1,
            CompareEntryStatus::HashDiffers | CompareEntryStatus::SizeDiffers => {
                s.differing += 1
            }
            CompareEntryStatus::OnlyLeft => s.only_left += 1,
            CompareEntryStatus::OnlyRight => s.only_right += 1,
        }
    }
    s
}

fn compute_verdict(
    s: &CompareSummary,
    left: &Option<TitleInfo>,
    right: &Option<TitleInfo>,
) -> CompareVerdict {
    if s.differing == 0 && s.only_left == 0 && s.only_right == 0 {
        return CompareVerdict::ByteIdentical;
    }
    match (left, right) {
        (Some(l), Some(r)) => {
            let same_base = match (&l.base_title_id, &r.base_title_id) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => l.title_id.eq_ignore_ascii_case(&r.title_id),
            };
            if !same_base {
                return CompareVerdict::DifferentTitles;
            }
            if l.title_version_raw != r.title_version_raw
                || !l.title_id.eq_ignore_ascii_case(&r.title_id)
            {
                CompareVerdict::SameTitleDifferentVersion
            } else {
                CompareVerdict::SameTitleSameVersionDiffers
            }
        }
        _ => CompareVerdict::Inconclusive,
    }
}

fn side_descriptor(s: &SideAnalysis) -> CompareSide {
    CompareSide {
        path: s.path.to_string_lossy().into_owned(),
        file_name: s.file_name.clone(),
        kind: s.kind,
        size: s.size,
        title: s.title.clone(),
        structural_errors: s.structural_errors.clone(),
        entry_count: s.entries.len(),
    }
}
