import { motion, AnimatePresence } from "framer-motion";
import { useEffect, useState } from "react";
import type { AnalyzeJob, VerifyJob } from "../types";
import { formatBytes, formatDuration } from "../lib/format";
import {
  buildVerdict,
  pillGlossary,
  type Verdict,
  type VerdictTone,
} from "../lib/verdict";
import { AnalysisPanel } from "./AnalysisPanel";

interface Props {
  job: VerifyJob;
  onRemove: (id: string) => void;
  analyzeJob?: AnalyzeJob;
  analyzeDismissed?: boolean;
  onAnalyzeStart: () => void;
  onAnalyzeDismiss: () => void;
  onAnalyzeOpenFolder: (path: string) => void;
}

export function FileCard({
  job,
  onRemove,
  analyzeJob,
  analyzeDismissed,
  onAnalyzeStart,
  onAnalyzeDismiss,
  onAnalyzeOpenFolder,
}: Props) {
  const [expanded, setExpanded] = useState(false);

  // Offer forensic analysis for any NSP/XCI — not just ones that fail the
  // overall check. Signature mismatches get reported as a soft fail (so
  // homebrew doesn't scream "INVALID"), but that's exactly when a curious
  // user may still want to scan the container for tampering. So we expose
  // Analyze whenever we see any NCA-level failure or an overall invalid
  // result, and auto-expand the card so the banner is visible.
  const isContainer =
    job.status === "done" &&
    job.result &&
    (job.result.kind === "nsp" || job.result.kind === "xci");
  const hasAnyNcaFailure =
    job.result?.ncas.some(
      (n) =>
        !n.header_hash_valid ||
        !n.key_area_valid ||
        n.header_signature_state === "invalid" ||
        n.content_hash_valid === false ||
        n.hash_tree_valid === false ||
        n.errors.length > 0,
    ) ?? false;
  const suspicious = !!isContainer && (!job.result!.valid || hasAnyNcaFailure);
  useEffect(() => {
    if (suspicious) setExpanded(true);
  }, [suspicious]);

  const statusColor =
    job.status === "done"
      ? job.result?.valid
        ? "text-accent-success"
        : "text-accent-danger"
      : job.status === "error"
        ? "text-accent-danger"
        : job.status === "running"
          ? "text-fg"
          : "text-fg-muted";

  const statusLabel =
    job.status === "queued"
      ? "Queued"
      : job.status === "running"
        ? job.deep
          ? "Deep verify..."
          : "Verifying..."
        : job.status === "error"
          ? "Failed"
          : job.result?.valid
            ? "Valid"
            : "Invalid";

  const duration =
    job.startedAt && job.finishedAt ? job.finishedAt - job.startedAt : null;

  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, scale: 0.98 }}
      transition={{ duration: 0.15, ease: [0.22, 1, 0.36, 1] }}
      className="card overflow-hidden"
    >
      <button
        className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-bg-hover"
        onClick={() => job.status === "done" && setExpanded((v) => !v)}
      >
        <StatusIcon job={job} />
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2">
            <span className="truncate text-sm font-medium text-fg">
              {job.fileName}
            </span>
            {job.result && (
              <span className="text-xs uppercase tracking-wide text-fg-subtle">
                {job.result.kind}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 text-xs text-fg-muted">
            <span className={statusColor}>{statusLabel}</span>
            {job.result?.size ? (
              <>
                <Dot />
                <span>{formatBytes(job.result.size)}</span>
              </>
            ) : null}
            {duration !== null && (
              <>
                <Dot />
                <span>{formatDuration(duration)}</span>
              </>
            )}
            {job.result?.ncas.length ? (
              <>
                <Dot />
                <span>{job.result.ncas.length} NCA{job.result.ncas.length > 1 ? "s" : ""}</span>
              </>
            ) : null}
          </div>
          {job.status === "running" && (
            <div className="mt-2 h-[2px] w-full overflow-hidden rounded-full bg-border">
              <motion.div
                className="h-full bg-fg"
                initial={{ width: 0 }}
                animate={{ width: `${Math.max(5, job.progress * 100)}%` }}
                transition={{ duration: 0.2 }}
              />
            </div>
          )}
        </div>
        <div className="flex items-center gap-1">
          {job.status === "done" && (
            <motion.div
              animate={{ rotate: expanded ? 90 : 0 }}
              transition={{ duration: 0.15 }}
              className="text-fg-subtle"
            >
              <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
                <path
                  d="M4 2l4 4-4 4"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </motion.div>
          )}
          <button
            className="rounded p-1 text-fg-subtle transition-colors hover:bg-bg hover:text-fg"
            onClick={(e) => {
              e.stopPropagation();
              onRemove(job.id);
            }}
            title="Remove"
          >
            <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
              <path
                d="M3 3l6 6M9 3l-6 6"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
              />
            </svg>
          </button>
        </div>
      </button>

      <AnimatePresence initial={false}>
        {expanded && job.result && (
          <motion.div
            key="detail"
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="overflow-hidden"
          >
            <ResultDetail
              job={job}
              analyzeJob={analyzeJob}
              showAnalyze={!!isContainer && !analyzeDismissed}
              suspicious={suspicious}
              onAnalyzeStart={onAnalyzeStart}
              onAnalyzeDismiss={onAnalyzeDismiss}
              onAnalyzeOpenFolder={onAnalyzeOpenFolder}
            />
          </motion.div>
        )}
      </AnimatePresence>

      {job.status === "error" && job.error && (
        <div className="border-t border-border bg-bg-elevated px-4 py-2 text-xs text-accent-danger">
          {job.error}
        </div>
      )}
    </motion.div>
  );
}

function ResultDetail({
  job,
  analyzeJob,
  showAnalyze,
  suspicious,
  onAnalyzeStart,
  onAnalyzeDismiss,
  onAnalyzeOpenFolder,
}: {
  job: VerifyJob;
  analyzeJob?: AnalyzeJob;
  showAnalyze: boolean;
  suspicious: boolean;
  onAnalyzeStart: () => void;
  onAnalyzeDismiss: () => void;
  onAnalyzeOpenFolder: (path: string) => void;
}) {
  if (!job.result) return null;
  const r = job.result;
  return (
    <div className="border-t border-border bg-bg-elevated/50 px-4 py-3">
      {r.title && <TitleBanner title={r.title} />}
      <ElaborateSection verdict={buildVerdict(r)} />
      {r.deep_notes.length > 0 && (
        <div className="mb-3 space-y-1">
          {r.deep_notes.map((n, i) => (
            <div key={`dn-${i}`} className="text-xs text-fg-muted">
              · {n}
            </div>
          ))}
        </div>
      )}
      {r.structural_errors.length > 0 && (
        <div className="mb-3 space-y-1">
          {r.structural_errors.map((e, i) => (
            <div
              key={i}
              className="text-xs text-accent-danger"
            >
              ! {e}
            </div>
          ))}
        </div>
      )}
      {r.ncas.length === 0 ? (
        <div className="text-xs text-fg-muted">No NCA files found.</div>
      ) : (
        <div className="space-y-2">
          {r.ncas.map((nca, i) => (
            <NcaRow key={i} nca={nca} />
          ))}
        </div>
      )}
      {showAnalyze && (
        <AnalysisPanel
          job={analyzeJob}
          suspicious={suspicious}
          onStart={onAnalyzeStart}
          onDismiss={onAnalyzeDismiss}
          onOpenFolder={onAnalyzeOpenFolder}
        />
      )}
    </div>
  );
}

function NcaRow({ nca }: { nca: import("../types").NcaVerifyReport }) {
  const overallValid =
    nca.header_hash_valid &&
    nca.key_area_valid &&
    nca.errors.length === 0 &&
    nca.header_signature_state !== "invalid" &&
    nca.content_hash_valid !== false &&
    nca.hash_tree_valid !== false;
  return (
    <div className="rounded-md border border-border bg-bg px-3 py-2">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span
              className={
                overallValid ? "text-accent-success" : "text-accent-danger"
              }
            >
              {overallValid ? "OK" : "FAIL"}
            </span>
            <span className="truncate font-mono text-xs text-fg">
              {nca.file_name}
            </span>
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-fg-muted">
            {nca.content_type && <span>{nca.content_type}</span>}
            {nca.title_id && (
              <>
                <Dot />
                <span className="font-mono">{nca.title_id}</span>
              </>
            )}
            {nca.master_key_rev !== null && (
              <>
                <Dot />
                <span>mkey {nca.master_key_rev}</span>
              </>
            )}
            {nca.has_rights_id && (
              <>
                <Dot />
                <span>title rights</span>
              </>
            )}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap justify-end gap-1 text-[10px] uppercase tracking-wide">
          <SigPill state={nca.header_signature_state} />
          <Pill ok={nca.header_hash_valid} label="Hash" />
          <Pill ok={nca.key_area_valid} label="Keys" />
          {nca.content_hash_valid !== null && (
            <Pill
              ok={nca.content_hash_valid}
              label="Body"
              title="Full NCA SHA-256 vs CNMT-declared hash"
            />
          )}
          {nca.hash_tree_valid !== null && (
            <Pill
              ok={nca.hash_tree_valid}
              label="Tree"
              title="PFS0 / IVFC hash-tree integrity inside NCA sections"
            />
          )}
        </div>
      </div>
      {nca.notes.length > 0 && (
        <div className="mt-2 space-y-0.5">
          {nca.notes.map((n, i) => (
            <div key={i} className="text-xs text-fg-muted">
              · {n}
            </div>
          ))}
        </div>
      )}
      {nca.errors.length > 0 && (
        <div className="mt-2 space-y-0.5">
          {nca.errors.map((e, i) => (
            <div key={i} className="text-xs text-accent-danger">
              · {e}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Pill({
  ok,
  label,
  title,
}: {
  ok: boolean;
  label: string;
  title?: string;
}) {
  return (
    <span
      className={[
        "rounded px-1.5 py-0.5 font-medium",
        ok
          ? "bg-accent-success/10 text-accent-success"
          : "bg-accent-danger/10 text-accent-danger",
      ].join(" ")}
      title={title}
    >
      {label}
    </span>
  );
}

function TitleBanner({ title }: { title: import("../types").TitleInfo }) {
  const typeBadge = title.meta_type;
  return (
    <div className="mb-3 flex flex-col gap-1 rounded-md border border-border bg-bg px-3 py-2">
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <span className="text-sm font-medium text-fg">
          {title.title_name ?? "Untitled"}
        </span>
        {title.publisher && (
          <span className="text-xs text-fg-muted">{title.publisher}</span>
        )}
        {title.display_version && (
          <span className="text-xs text-fg-muted">
            v{title.display_version}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-fg-muted">
        <span className="rounded bg-bg-elevated px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-fg">
          {typeBadge}
        </span>
        <span className="font-mono">{title.title_id}</span>
        {title.base_title_id && title.base_title_id !== title.title_id && (
          <>
            <Dot />
            <span className="font-mono">→ {title.base_title_id}</span>
          </>
        )}
        <Dot />
        <span>{title.title_version}</span>
        <Dot />
        <span>
          {title.content_count} content
          {title.content_count === 1 ? "" : "s"}
        </span>
      </div>
    </div>
  );
}

function SigPill({ state }: { state: import("../types").SigState }) {
  const classes =
    state === "valid"
      ? "bg-accent-success/10 text-accent-success"
      : state === "invalid"
        ? "bg-accent-danger/10 text-accent-danger"
        : "bg-fg-muted/10 text-fg-muted";
  const label = state === "not_checked" ? "Sig?" : "Sig";
  const title =
    state === "valid"
      ? "RSA-2048-PSS signature verified against retail public key"
      : state === "invalid"
        ? "RSA signature does not match retail public key (may be homebrew / CFW / modified)"
        : "Signature not checked";
  return (
    <span
      className={["rounded px-1.5 py-0.5 font-medium", classes].join(" ")}
      title={title}
    >
      {label}
    </span>
  );
}

function Dot() {
  return <span className="text-fg-subtle">·</span>;
}

function ElaborateSection({ verdict }: { verdict: Verdict }) {
  const [open, setOpen] = useState(false);
  const [showGlossary, setShowGlossary] = useState(false);
  const toneStyles = verdictToneStyles(verdict.tone);

  return (
    <div className="mb-3">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className={[
          "flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left text-xs transition-colors duration-150",
          toneStyles.button,
        ].join(" ")}
        aria-expanded={open}
      >
        <span className="flex items-center gap-2">
          <span
            className={[
              "inline-block h-1.5 w-1.5 rounded-full",
              toneStyles.dot,
            ].join(" ")}
          />
          <span className={["font-medium", toneStyles.headline].join(" ")}>
            {verdict.headline}
          </span>
        </span>
        <span className="flex items-center gap-1.5 text-fg-muted">
          <span className="text-[11px]">
            {open ? "Hide details" : "Elaborate"}
          </span>
          <motion.span
            animate={{ rotate: open ? 90 : 0 }}
            transition={{ duration: 0.15 }}
            className="inline-flex"
          >
            <svg width="10" height="10" viewBox="0 0 12 12" fill="none">
              <path
                d="M4 2l4 4-4 4"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </motion.span>
        </span>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            key="elab"
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="overflow-hidden"
          >
            <div className="mt-2 space-y-2 rounded-md border border-border bg-bg px-3 py-3 text-xs leading-relaxed text-fg">
              <p className="text-fg">{verdict.summary}</p>
              {verdict.bullets.length > 0 && (
                <ul className="space-y-1 text-fg-muted">
                  {verdict.bullets.map((b, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="mt-1.5 inline-block h-1 w-1 shrink-0 rounded-full bg-fg-subtle" />
                      <span>{b}</span>
                    </li>
                  ))}
                </ul>
              )}
              <button
                type="button"
                onClick={() => setShowGlossary((v) => !v)}
                className="mt-1 text-[11px] font-medium text-fg-muted underline decoration-fg-subtle decoration-dotted underline-offset-2 hover:text-fg"
              >
                {showGlossary ? "Hide pill glossary" : "What do the pills mean?"}
              </button>
              <AnimatePresence initial={false}>
                {showGlossary && (
                  <motion.div
                    key="gloss"
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: "auto", opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.15 }}
                    className="overflow-hidden"
                  >
                    <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-[11px]">
                      {pillGlossary().map((g) => (
                        <div key={g.label} className="contents">
                          <dt className="font-mono uppercase tracking-wide text-fg">
                            {g.label}
                          </dt>
                          <dd className="text-fg-muted">{g.meaning}</dd>
                        </div>
                      ))}
                    </dl>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function verdictToneStyles(tone: VerdictTone): {
  button: string;
  dot: string;
  headline: string;
} {
  switch (tone) {
    case "clean":
      return {
        button:
          "border-accent-success/25 bg-accent-success/[0.06] hover:bg-accent-success/[0.10]",
        dot: "bg-accent-success",
        headline: "text-fg",
      };
    case "repack":
      return {
        button:
          "border-accent-warning/25 bg-accent-warning/[0.06] hover:bg-accent-warning/[0.10]",
        dot: "bg-accent-warning",
        headline: "text-fg",
      };
    case "damaged":
      return {
        button:
          "border-accent-danger/30 bg-accent-danger/[0.06] hover:bg-accent-danger/[0.10]",
        dot: "bg-accent-danger",
        headline: "text-fg",
      };
    case "partial":
      return {
        button: "border-border bg-bg hover:bg-bg-hover",
        dot: "bg-fg-muted",
        headline: "text-fg",
      };
    default:
      return {
        button: "border-border bg-bg hover:bg-bg-hover",
        dot: "bg-fg-subtle",
        headline: "text-fg",
      };
  }
}

function StatusIcon({ job }: { job: VerifyJob }) {
  if (job.status === "running") {
    return (
      <div className="flex h-7 w-7 items-center justify-center">
        <div className="spinner" />
      </div>
    );
  }
  if (job.status === "queued") {
    return (
      <div className="flex h-7 w-7 items-center justify-center text-fg-subtle">
        <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
          <circle
            cx="7"
            cy="7"
            r="5.5"
            stroke="currentColor"
            strokeWidth="1.2"
          />
          <path
            d="M7 4v3l2 1"
            stroke="currentColor"
            strokeWidth="1.2"
            strokeLinecap="round"
          />
        </svg>
      </div>
    );
  }
  if (job.status === "error") {
    return (
      <div className="flex h-7 w-7 items-center justify-center text-accent-danger">
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
          <circle
            cx="8"
            cy="8"
            r="6.5"
            stroke="currentColor"
            strokeWidth="1.3"
          />
          <path
            d="M8 4v4.5M8 11v.5"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
        </svg>
      </div>
    );
  }
  const valid = job.result?.valid ?? false;
  return (
    <div
      className={[
        "flex h-7 w-7 items-center justify-center",
        valid ? "text-accent-success" : "text-accent-danger",
      ].join(" ")}
    >
      {valid ? (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
          <circle
            cx="8"
            cy="8"
            r="6.5"
            stroke="currentColor"
            strokeWidth="1.3"
          />
          <path
            d="M5 8l2 2 4-4"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      ) : (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
          <circle
            cx="8"
            cy="8"
            r="6.5"
            stroke="currentColor"
            strokeWidth="1.3"
          />
          <path
            d="M5.5 5.5l5 5M10.5 5.5l-5 5"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
        </svg>
      )}
    </div>
  );
}
