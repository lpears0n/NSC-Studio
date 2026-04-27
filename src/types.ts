export type FileKind = "nsp" | "xci" | "nca" | "unknown";

export type VerifyStatus = "queued" | "running" | "done" | "error";

export type SigState = "valid" | "invalid" | "not_checked";

export interface NcaVerifyReport {
  file_name: string;
  size: number;
  title_id: string | null;
  content_type: string | null;
  sdk_version: string | null;
  master_key_rev: number | null;
  has_rights_id: boolean;
  header_signature_state: SigState;
  header_hash_valid: boolean;
  key_area_valid: boolean;
  full_hash_valid: boolean | null;
  /** Full NCA body hash vs CNMT-declared hash. Null if not checked (quick mode). */
  content_hash_valid: boolean | null;
  /** PFS0 / IVFC hash-tree verification. Null if not checked (quick mode). */
  hash_tree_valid: boolean | null;
  errors: string[];
  notes: string[];
}

export interface TitleInfo {
  title_id: string;
  base_title_id: string | null;
  meta_type: string;
  title_version_raw: number;
  title_version: string;
  title_name: string | null;
  publisher: string | null;
  display_version: string | null;
  content_count: number;
}

export interface ContainerEntry {
  name: string;
  size: number;
  offset: number;
  sha256_first_200: string | null;
  sha256_match: boolean | null;
}

export interface VerifyResult {
  path: string;
  kind: FileKind;
  size: number;
  valid: boolean;
  duration_ms: number;
  entries: ContainerEntry[];
  ncas: NcaVerifyReport[];
  structural_errors: string[];
  /** Whether deep verify (CNMT body hash + IVFC/PFS0 tree + NACP) was run. */
  deep: boolean;
  title: TitleInfo | null;
  deep_notes: string[];
}

export interface VerifyJob {
  id: string;
  path: string;
  fileName: string;
  size: number;
  status: VerifyStatus;
  progress: number;
  /** Whether this job should run the full NSC_BUILDER-equivalent deep pass. */
  deep: boolean;
  result: VerifyResult | null;
  error: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}

export type ExtractStatus = "queued" | "running" | "done" | "error";

export interface ExtractedFile {
  name: string;
  path: string;
  size: number;
}

export interface ExtractResult {
  output_dir: string;
  kind: FileKind;
  files: ExtractedFile[];
  total_bytes: number;
  duration_ms: number;
}

export interface ExtractJob {
  id: string;
  path: string;
  fileName: string;
  outputDir: string;
  status: ExtractStatus;
  progress: number;
  result: ExtractResult | null;
  error: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}

export type Mode = "verify" | "extract" | "convert" | "compare" | "sweep";

// ---------------------------------------------------------------------------
// Compare mode
// ---------------------------------------------------------------------------

export type CompareStatus = "idle" | "running" | "done" | "error";

export type CompareEntryStatus =
  | "identical"
  | "size_differs"
  | "hash_differs"
  | "only_left"
  | "only_right";

export type CompareEntryCategory =
  | "nca"
  | "meta"
  | "ticket"
  | "cert"
  | "xml"
  | "image"
  | "other";

export type CompareVerdict =
  | "byte_identical"
  | "same_title_same_version_differs"
  | "same_title_different_version"
  | "different_titles"
  | "inconclusive";

export interface CompareSide {
  path: string;
  file_name: string;
  kind: FileKind | "nsz" | "xcz";
  size: number;
  title: TitleInfo | null;
  structural_errors: string[];
  entry_count: number;
}

export interface CompareEntry {
  name: string;
  category: CompareEntryCategory;
  left_size: number | null;
  right_size: number | null;
  left_hash: string | null;
  right_hash: string | null;
  status: CompareEntryStatus;
}

export interface CompareSummary {
  total_unique: number;
  identical: number;
  differing: number;
  only_left: number;
  only_right: number;
  left_total: number;
  right_total: number;
}

export interface CompareResult {
  left: CompareSide;
  right: CompareSide;
  entries: CompareEntry[];
  summary: CompareSummary;
  verdict: CompareVerdict;
  duration_ms: number;
  notes: string[];
}

export interface CompareJob {
  id: string;
  leftPath: string;
  rightPath: string;
  leftName: string;
  rightName: string;
  status: CompareStatus;
  progress: number;
  result: CompareResult | null;
  error: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}

export type SweepStatus =
  | "idle"
  | "arming"
  | "scanning"
  | "done"
  | "stopped"
  | "error";

export type SweepItemStatus =
  | "pending"
  | "decompressing"
  | "verifying"
  | "done"
  | "error"
  | "skipped";

export interface SweepItem {
  id: string;
  path: string;
  file_name: string;
  size: number;
  kind: string;
  status: SweepItemStatus;
  progress: number;
  duration_ms: number;
  result: VerifyResult | null;
  error: string | null;
  notes: string[];
}

export interface SweepSnapshot {
  watch_folder: string;
  settle_ms: number;
  deep: boolean;
  status: SweepStatus;
  started_at_ms: number;
  armed_at_ms: number;
  finished_at_ms: number;
  seconds_until_scan: number | null;
  ms_until_scan: number | null;
  items: SweepItem[];
  error: string | null;
}

export type ConvertOp =
  | "xci_to_nsp"
  | "nsp_to_xci"
  | "trim_xci"
  | "auto_rename"
  | "nsz_decompress"
  | "xcz_decompress";

export type ConvertStatus = "queued" | "running" | "done" | "error";

export interface ConvertResult {
  op: ConvertOp;
  source_path: string;
  output_path: string;
  input_size: number;
  output_size: number;
  entries_written: number;
  duration_ms: number;
  notes: string[];
}

export interface ConvertJob {
  id: string;
  op: ConvertOp;
  path: string;
  fileName: string;
  outputDir: string;
  status: ConvertStatus;
  progress: number;
  result: ConvertResult | null;
  error: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}

export type AnalyzeStatus = "idle" | "running" | "done" | "error";

export type AnalysisSeverity = "info" | "warn" | "suspicious" | "critical";

export type AnalysisVerdict =
  | "clean"
  | "notable"
  | "suspicious"
  | "likely_tampered";

export type AnalysisEntryCategory =
  | "nca"
  | "ticket"
  | "cert"
  | "xml"
  | "image"
  | "unknown"
  | "suspicious";

export interface AnalysisFinding {
  severity: AnalysisSeverity;
  category: string;
  file_name: string;
  message: string;
  details: string | null;
}

export interface AnalysisSummary {
  verdict: AnalysisVerdict;
  total_entries: number;
  analyzed_files: number;
  unexpected_entries: number;
  xml_issues: number;
  executable_content: number;
  magic_mismatches: number;
}

export interface AnalysisEntry {
  name: string;
  size: number;
  category: AnalysisEntryCategory;
  extracted_path: string | null;
}

export interface AnalysisReport {
  source_path: string;
  extracted_to: string;
  summary: AnalysisSummary;
  entries: AnalysisEntry[];
  findings: AnalysisFinding[];
  duration_ms: number;
}

export interface AnalyzeJob {
  id: string;
  path: string;
  fileName: string;
  status: AnalyzeStatus;
  progress: number;
  report: AnalysisReport | null;
  error: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}
