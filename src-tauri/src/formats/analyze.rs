//! Forensic analysis of NSP/XCI contents for tamper / malware detection.
//!
//! Rationale: Nintendo's own content (NCA files) is protected by AES-128-XTS,
//! SHA-256 hashes, and RSA-2048 signatures — tampering with an NCA will
//! already fail verification in `formats::nca`. What isn't cryptographically
//! protected is the *outer* container: the PFS0/HFS0 file list itself, and
//! any sidecar metadata (tickets, certs, XML) that a distributor can add,
//! modify, or sneak extra files into.
//!
//! So the useful "is this modified/infected?" analysis is:
//!   1. Extract only the small non-NCA entries (they're the attack surface).
//!   2. Check each one for unexpected types (scripts, executables).
//!   3. Check each one for magic-byte vs extension mismatch.
//!   4. Safely parse XML and scan for script injection / XXE indicators /
//!      suspicious URLs / encoded payloads.
//!   5. Cross-check: any PFS0 entry whose extension is unknown for Switch
//!      distribution formats is itself a red flag.

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{AppError, AppResult};

use super::{FileKind, detect_kind, hfs0, pfs0};

/// Max per-file extract size for analysis. Files larger than this are
/// inspected by magic bytes only; we never copy gigabytes of NCA content
/// into the analysis scratch directory.
const ANALYSIS_MAX_EXTRACT_BYTES: u64 = 16 * 1024 * 1024;
const MAGIC_SNIFF_BYTES: usize = 64;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum Severity {
    Info,
    Warn,
    Suspicious,
    Critical,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Notable,
    Suspicious,
    LikelyTampered,
}

#[derive(Serialize, Clone, Debug)]
pub struct AnalysisFinding {
    pub severity: Severity,
    pub category: String,
    pub file_name: String,
    pub message: String,
    pub details: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct AnalysisSummary {
    pub verdict: Verdict,
    pub total_entries: usize,
    pub analyzed_files: usize,
    pub unexpected_entries: usize,
    pub xml_issues: usize,
    pub executable_content: usize,
    pub magic_mismatches: usize,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryCategory {
    Nca,
    Ticket,
    Cert,
    Xml,
    Image,
    Unknown,
    Suspicious,
}

#[derive(Serialize, Clone, Debug)]
pub struct AnalysisEntry {
    pub name: String,
    pub size: u64,
    pub category: EntryCategory,
    pub extracted_path: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct AnalysisReport {
    pub source_path: String,
    pub extracted_to: String,
    pub summary: AnalysisSummary,
    pub entries: Vec<AnalysisEntry>,
    pub findings: Vec<AnalysisFinding>,
    pub duration_ms: u64,
}

/// Entry point.
pub fn analyze_path<F>(
    source: &Path,
    temp_dir: &Path,
    progress: &F,
) -> AppResult<AnalysisReport>
where
    F: Fn(f32) + Send + Sync,
{
    let start = std::time::Instant::now();
    let kind = detect_kind(source)?;
    fs::create_dir_all(temp_dir)?;
    progress(0.02);

    let entries_raw: Vec<(String, u64, u64)> = match kind {
        FileKind::Nsp => {
            let mut r = BufReader::with_capacity(1 << 20, File::open(source)?);
            let pfs = pfs0::read_pfs0(&mut r, 0)?;
            pfs.entries
                .into_iter()
                .map(|e| (e.name, e.data_offset, e.size))
                .collect()
        }
        FileKind::Xci => {
            let mut r = BufReader::with_capacity(1 << 20, File::open(source)?);
            let xci = hfs0::read_xci(&mut r)?;
            let mut out = Vec::new();
            for p in &xci.partitions {
                for e in &p.entries {
                    out.push((
                        format!("{}/{}", p.name, e.name),
                        e.data_offset,
                        e.size,
                    ));
                }
            }
            out
        }
        FileKind::Nca | FileKind::Nsz | FileKind::Xcz | FileKind::Unknown => {
            return Err(AppError::UnsupportedFormat(
                "analysis only supports NSP and XCI".into(),
            ));
        }
    };

    let total_entries = entries_raw.len();
    let mut findings: Vec<AnalysisFinding> = Vec::new();
    let mut analysis_entries: Vec<AnalysisEntry> = Vec::new();

    let mut file = File::open(source)?;

    for (idx, (name, offset, size)) in entries_raw.iter().enumerate() {
        progress(0.05 + 0.85 * (idx as f32 / total_entries.max(1) as f32));

        let ext = extension_lowercase(name);
        let basename_only = name.rsplit('/').next().unwrap_or(name);

        // -- Whitelist/flagged extension check ----------------------------
        let (category, category_finding) = categorize_and_check(&ext, basename_only);
        if let Some(f) = category_finding {
            findings.push(f);
        }

        // -- Magic-byte sniff on the first few bytes ----------------------
        let mut magic = [0u8; MAGIC_SNIFF_BYTES];
        let read_n = if *size > 0 {
            file.seek(SeekFrom::Start(*offset))?;
            let n = (*size as usize).min(MAGIC_SNIFF_BYTES);
            file.read(&mut magic[..n]).unwrap_or(0)
        } else {
            0
        };
        let magic_slice = &magic[..read_n];

        findings.extend(magic_byte_findings(basename_only, &ext, magic_slice));

        // -- Extract small metadata files for deeper inspection -----------
        let should_extract = matches!(
            category,
            EntryCategory::Xml
                | EntryCategory::Ticket
                | EntryCategory::Cert
                | EntryCategory::Image
                | EntryCategory::Unknown
                | EntryCategory::Suspicious
        ) && *size <= ANALYSIS_MAX_EXTRACT_BYTES;

        let mut extracted_path: Option<PathBuf> = None;
        if should_extract {
            let dest = temp_dir.join(sanitize_for_fs(basename_only));
            extract_range(&mut file, *offset, *size, &dest)?;
            extracted_path = Some(dest);
        }

        if let (Some(p), true) = (extracted_path.as_deref(), category == EntryCategory::Xml) {
            findings.extend(analyze_xml_file(basename_only, p));
        }

        // Additional scan for any extracted non-NCA file: scan raw bytes for
        // script-ish patterns (powershell, cmd, shebang, eval, etc.).
        if let Some(p) = extracted_path.as_deref() {
            if category != EntryCategory::Xml {
                findings.extend(scan_bytes_for_scripts(basename_only, p));
            }
        }

        analysis_entries.push(AnalysisEntry {
            name: name.clone(),
            size: *size,
            category,
            extracted_path: extracted_path.map(|p| p.to_string_lossy().into_owned()),
        });
    }

    progress(0.95);

    // -- Cross-checks (NSP-wide) --------------------------------------------
    findings.extend(cross_checks(&analysis_entries));

    // -- Summarize ----------------------------------------------------------
    let summary = summarize(total_entries, &analysis_entries, &findings);
    progress(1.0);

    Ok(AnalysisReport {
        source_path: source.to_string_lossy().into_owned(),
        extracted_to: temp_dir.to_string_lossy().into_owned(),
        summary,
        entries: analysis_entries,
        findings,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

// ---------------------------------------------------------------------------

fn extension_lowercase(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    let dot = base.rfind('.');
    match dot {
        Some(i) => base[i + 1..].to_ascii_lowercase(),
        None => String::new(),
    }
}

fn sanitize_for_fs(name: &str) -> PathBuf {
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

fn extract_range<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    dest: &Path,
) -> AppResult<()> {
    reader.seek(SeekFrom::Start(offset))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = File::create(dest)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let got = reader.read(&mut buf[..want])?;
        if got == 0 {
            break;
        }
        out.write_all(&buf[..got])?;
        remaining -= got as u64;
    }
    out.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Categorization
// ---------------------------------------------------------------------------

/// Extensions legitimately found inside Nintendo NSP / XCI distributions.
fn is_expected_ext(ext: &str) -> bool {
    matches!(
        ext,
        "nca" | "cnmt" | "ncz" | "tik" | "cert" | "xml" | "jpg" | "jpeg" | "png" | "bmp" | "dat"
    )
}

/// Extensions that strongly suggest malware or tampering when found inside an NSP.
fn is_flagged_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe"
            | "dll"
            | "sys"
            | "scr"
            | "com"
            | "msi"
            | "bat"
            | "cmd"
            | "ps1"
            | "psm1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "sh"
            | "bash"
            | "zsh"
            | "py"
            | "pyc"
            | "rb"
            | "pl"
            | "jar"
            | "apk"
            | "elf"
            | "so"
            | "dylib"
            | "app"
            | "deb"
            | "rpm"
            | "zip"
            | "rar"
            | "7z"
            | "tar"
            | "gz"
            | "xz"
            | "iso"
            | "lnk"
            | "url"
            | "reg"
            | "inf"
            | "chm"
    )
}

fn categorize_and_check(
    ext: &str,
    basename: &str,
) -> (EntryCategory, Option<AnalysisFinding>) {
    if is_flagged_ext(ext) {
        return (
            EntryCategory::Suspicious,
            Some(AnalysisFinding {
                severity: Severity::Critical,
                category: "suspicious_file_type".into(),
                file_name: basename.to_string(),
                message: format!(
                    "file has a suspicious extension '.{ext}' \
                     that should never appear in a legitimate NSP/XCI"
                ),
                details: None,
            }),
        );
    }

    let cat = match ext {
        "nca" | "ncz" => EntryCategory::Nca,
        "cnmt" => EntryCategory::Nca,
        "tik" => EntryCategory::Ticket,
        "cert" => EntryCategory::Cert,
        "xml" => EntryCategory::Xml,
        "jpg" | "jpeg" | "png" | "bmp" => EntryCategory::Image,
        _ => EntryCategory::Unknown,
    };

    let finding = if !is_expected_ext(ext) {
        Some(AnalysisFinding {
            severity: Severity::Warn,
            category: "unexpected_file_type".into(),
            file_name: basename.to_string(),
            message: format!(
                "file has an unexpected extension '.{ext}' \
                 not typical of Switch distribution packages"
            ),
            details: None,
        })
    } else {
        None
    };

    (cat, finding)
}

// ---------------------------------------------------------------------------
// Magic-byte checks
// ---------------------------------------------------------------------------

fn magic_byte_findings(
    file_name: &str,
    ext: &str,
    magic: &[u8],
) -> Vec<AnalysisFinding> {
    let mut out = Vec::new();

    let pe_detected = magic.starts_with(b"MZ");
    let elf_detected = magic.starts_with(&[0x7F, 0x45, 0x4C, 0x46]);
    let macho_detected = magic.len() >= 4
        && matches!(
            &magic[..4],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
        );
    let zip_detected = magic.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || magic.starts_with(&[0x50, 0x4B, 0x05, 0x06]);
    let shebang_detected = magic.starts_with(b"#!");

    if pe_detected && !matches!(ext, "exe" | "dll" | "sys" | "scr") {
        out.push(AnalysisFinding {
            severity: Severity::Critical,
            category: "executable_content".into(),
            file_name: file_name.to_string(),
            message: "file contains a Windows PE executable header ('MZ') \
                     disguised as a non-executable file"
                .into(),
            details: None,
        });
    }
    if elf_detected {
        out.push(AnalysisFinding {
            severity: Severity::Critical,
            category: "executable_content".into(),
            file_name: file_name.to_string(),
            message: "file contains an ELF executable header".into(),
            details: None,
        });
    }
    if macho_detected {
        out.push(AnalysisFinding {
            severity: Severity::Critical,
            category: "executable_content".into(),
            file_name: file_name.to_string(),
            message: "file contains a Mach-O executable header".into(),
            details: None,
        });
    }
    if zip_detected && !matches!(ext, "zip" | "apk" | "jar") {
        out.push(AnalysisFinding {
            severity: Severity::Suspicious,
            category: "hidden_archive".into(),
            file_name: file_name.to_string(),
            message: "file contains a ZIP archive header disguised as another type"
                .into(),
            details: None,
        });
    }
    if shebang_detected {
        out.push(AnalysisFinding {
            severity: Severity::Suspicious,
            category: "script_content".into(),
            file_name: file_name.to_string(),
            message: "file starts with a shebang ('#!') script interpreter line"
                .into(),
            details: None,
        });
    }

    // -- Ext-specific sanity checks --------------------------------------
    if ext == "xml" && !magic.is_empty() {
        let starts_ok = magic.starts_with(b"<?xml")
            || magic.starts_with(b"\xEF\xBB\xBF<?xml")
            || magic.first().copied() == Some(b'<');
        if !starts_ok {
            out.push(AnalysisFinding {
                severity: Severity::Suspicious,
                category: "magic_mismatch".into(),
                file_name: file_name.to_string(),
                message: "file has .xml extension but does not start with XML markup"
                    .into(),
                details: Some(format!("first bytes: {}", hex_preview(magic, 16))),
            });
        }
    }
    if matches!(ext, "jpg" | "jpeg") && !magic.starts_with(&[0xFF, 0xD8, 0xFF]) {
        out.push(AnalysisFinding {
            severity: Severity::Warn,
            category: "magic_mismatch".into(),
            file_name: file_name.to_string(),
            message: "file has JPEG extension but missing JPEG magic".into(),
            details: Some(format!("first bytes: {}", hex_preview(magic, 16))),
        });
    }
    if ext == "png" && magic.len() >= 8 {
        let png_magic: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        if magic[..8] != png_magic {
            out.push(AnalysisFinding {
                severity: Severity::Warn,
                category: "magic_mismatch".into(),
                file_name: file_name.to_string(),
                message: "file has PNG extension but missing PNG magic".into(),
                details: Some(format!("first bytes: {}", hex_preview(magic, 16))),
            });
        }
    }

    out
}

fn hex_preview(bytes: &[u8], max: usize) -> String {
    let take = bytes.len().min(max);
    bytes[..take]
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// XML analysis
// ---------------------------------------------------------------------------

fn analyze_xml_file(file_name: &str, path: &Path) -> Vec<AnalysisFinding> {
    let mut out = Vec::new();
    let content = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            out.push(AnalysisFinding {
                severity: Severity::Warn,
                category: "xml_read_error".into(),
                file_name: file_name.to_string(),
                message: format!("could not read XML as UTF-8: {e}"),
                details: None,
            });
            return out;
        }
    };

    // -- String-level scans before parsing (picks up things a parser may
    //    strip, such as comments or DOCTYPEs or XML entity injection) ------
    let lower = content.to_ascii_lowercase();

    if lower.contains("<!doctype") || lower.contains("<!entity") {
        out.push(AnalysisFinding {
            severity: Severity::Critical,
            category: "xxe_risk".into(),
            file_name: file_name.to_string(),
            message: "XML contains DOCTYPE or ENTITY declarations (XXE risk). \
                     Legitimate Switch CNMT-style XML never uses DTDs."
                .into(),
            details: None,
        });
    }

    for pat in &[
        "<script",
        "javascript:",
        "<iframe",
        "onload=",
        "onerror=",
        "eval(",
        "document.write",
        "powershell",
        "cmd.exe",
        "system32",
        "bash -c",
        "sh -c",
        "curl http",
        "wget http",
        "invoke-expression",
        "iex(",
        "base64 -d",
        "frombase64string",
    ] {
        if lower.contains(pat) {
            out.push(AnalysisFinding {
                severity: Severity::Critical,
                category: "script_injection".into(),
                file_name: file_name.to_string(),
                message: format!("XML contains suspicious token: '{pat}'"),
                details: None,
            });
        }
    }

    // Long base64-ish payload detection — a CNMT XML should not contain
    // multi-hundred-char base64 strings.
    if let Some(run) = longest_base64_run(&content) {
        if run >= 200 {
            out.push(AnalysisFinding {
                severity: Severity::Suspicious,
                category: "encoded_payload".into(),
                file_name: file_name.to_string(),
                message: format!(
                    "XML contains a long base64-like run of {run} characters \
                     (possible encoded payload)"
                ),
                details: None,
            });
        }
    }

    // Find HTTP/HTTPS URLs — CNMT-style XML should never reference external URLs.
    let urls = find_urls(&content);
    if !urls.is_empty() {
        let joined = urls.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        out.push(AnalysisFinding {
            severity: Severity::Suspicious,
            category: "external_url".into(),
            file_name: file_name.to_string(),
            message: format!(
                "XML references {} external URL(s) — unusual in Switch metadata",
                urls.len()
            ),
            details: Some(joined),
        });
    }

    // -- Actual DOM parse (safe, no DTD/XXE processing) -------------------
    // roxmltree is read-only, does not fetch external entities, and does
    // not execute anything.
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        ..Default::default()
    };
    match roxmltree::Document::parse_with_options(&content, opts) {
        Ok(doc) => {
            let root = doc.root_element();
            let root_name = root.tag_name().name();
            // Common legitimate roots for CNMT-sidecar / nxdumptool XMLs
            let legit_roots = [
                "ContentMeta",
                "ncmContentMeta",
                "NcmContentMeta",
                "Program",
                "Application",
                "AddOnContent",
                "Patch",
                "SystemUpdate",
                "SystemProgram",
                "SystemData",
                "SystemDataArchive",
                "DeltaFragment",
                "Delta",
                "Manual",
                "CertificateChain",
                "TicketInfo",
            ];
            if !legit_roots.iter().any(|r| r.eq_ignore_ascii_case(root_name)) {
                out.push(AnalysisFinding {
                    severity: Severity::Warn,
                    category: "unexpected_xml_root".into(),
                    file_name: file_name.to_string(),
                    message: format!(
                        "XML root element '{root_name}' is not a known Switch metadata schema"
                    ),
                    details: None,
                });
            }
        }
        Err(e) => {
            out.push(AnalysisFinding {
                severity: Severity::Suspicious,
                category: "malformed_xml".into(),
                file_name: file_name.to_string(),
                message: format!("XML failed to parse: {e}"),
                details: None,
            });
        }
    }

    out
}

fn longest_base64_run(s: &str) -> Option<usize> {
    let mut best = 0usize;
    let mut cur = 0usize;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    if best > 0 { Some(best) } else { None }
}

fn find_urls(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = s.to_ascii_lowercase();
    for needle in &["http://", "https://", "ftp://"] {
        let mut i = 0;
        while let Some(pos) = lower[i..].find(needle) {
            let start = i + pos;
            let end = s[start..]
                .find(|c: char| {
                    c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == '\''
                })
                .map(|n| start + n)
                .unwrap_or(s.len());
            let url = s[start..end].trim().to_string();
            if !url.is_empty() && url.len() < 1024 {
                out.push(url);
            }
            i = end;
            if i >= s.len() {
                break;
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Raw-byte script scan (non-XML)
// ---------------------------------------------------------------------------

fn scan_bytes_for_scripts(file_name: &str, path: &Path) -> Vec<AnalysisFinding> {
    let mut out = Vec::new();
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return out,
    };
    if bytes.len() > 4 * 1024 * 1024 {
        return out;
    }
    let text: String = bytes.iter().map(|&b| b as char).collect();
    let lower = text.to_ascii_lowercase();

    for pat in &[
        "powershell.exe",
        "cmd.exe /c",
        "invoke-expression",
        "downloadstring",
        "certutil -urlcache",
        "bitsadmin /transfer",
        "curl http",
        "wget http",
        "#!/bin/bash",
        "#!/bin/sh",
        "#!/usr/bin/env",
    ] {
        if lower.contains(pat) {
            out.push(AnalysisFinding {
                severity: Severity::Critical,
                category: "script_content".into(),
                file_name: file_name.to_string(),
                message: format!("file contains script-like string: '{pat}'"),
                details: None,
            });
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Cross-checks
// ---------------------------------------------------------------------------

fn cross_checks(entries: &[AnalysisEntry]) -> Vec<AnalysisFinding> {
    let mut out = Vec::new();

    // Any two entries with identical names?
    let mut seen: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    for e in entries {
        *seen.entry(e.name.as_str()).or_insert(0) += 1;
    }
    for (name, count) in seen {
        if count > 1 {
            out.push(AnalysisFinding {
                severity: Severity::Suspicious,
                category: "duplicate_entry".into(),
                file_name: name.to_string(),
                message: format!(
                    "duplicate entry name appears {count} times in the container"
                ),
                details: None,
            });
        }
    }

    // At least one NCA?
    let nca_count = entries
        .iter()
        .filter(|e| e.category == EntryCategory::Nca)
        .count();
    if nca_count == 0 {
        out.push(AnalysisFinding {
            severity: Severity::Critical,
            category: "no_nca".into(),
            file_name: String::new(),
            message: "container has no NCA files — not a valid Switch distribution".into(),
            details: None,
        });
    }

    out
}

// ---------------------------------------------------------------------------
// Summary / verdict
// ---------------------------------------------------------------------------

fn summarize(
    total_entries: usize,
    entries: &[AnalysisEntry],
    findings: &[AnalysisFinding],
) -> AnalysisSummary {
    let analyzed_files = entries
        .iter()
        .filter(|e| e.extracted_path.is_some())
        .count();
    let unexpected = entries
        .iter()
        .filter(|e| matches!(e.category, EntryCategory::Unknown | EntryCategory::Suspicious))
        .count();
    let xml_issues = findings
        .iter()
        .filter(|f| {
            matches!(
                f.category.as_str(),
                "xxe_risk"
                    | "script_injection"
                    | "encoded_payload"
                    | "external_url"
                    | "unexpected_xml_root"
                    | "malformed_xml"
                    | "xml_read_error"
            )
        })
        .count();
    let executable_content = findings
        .iter()
        .filter(|f| {
            matches!(
                f.category.as_str(),
                "executable_content" | "hidden_archive" | "script_content"
            )
        })
        .count();
    let magic_mismatches = findings
        .iter()
        .filter(|f| f.category == "magic_mismatch")
        .count();

    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let suspicious = findings
        .iter()
        .filter(|f| f.severity == Severity::Suspicious)
        .count();
    let warn = findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .count();

    let verdict = if critical > 0 {
        Verdict::LikelyTampered
    } else if suspicious > 0 {
        Verdict::Suspicious
    } else if warn > 0 {
        Verdict::Notable
    } else {
        Verdict::Clean
    };

    AnalysisSummary {
        verdict,
        total_entries,
        analyzed_files,
        unexpected_entries: unexpected,
        xml_issues,
        executable_content,
        magic_mismatches,
    }
}
