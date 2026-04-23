import { motion, AnimatePresence } from "framer-motion";
import type {
  AnalysisFinding,
  AnalysisReport,
  AnalysisSeverity,
  AnalysisVerdict,
  AnalyzeJob,
} from "../types";
import { formatDuration } from "../lib/format";

interface Props {
  job: AnalyzeJob | undefined;
  /** Whether verification turned up anything concerning (overall invalid,
   * any NCA failure, etc). Controls the prominence of the prompt. */
  suspicious: boolean;
  onStart: () => void;
  onDismiss: () => void;
  onOpenFolder: (path: string) => void;
}

/**
 * Forensic-analysis section. Four states:
 *   1. idle / undefined job  → prompt banner (warning if suspicious, subtle otherwise)
 *   2. running               → progress bar with "Analyzing..."
 *   3. done                  → verdict header + findings list + actions
 *   4. error                 → error row with retry
 */
export function AnalysisPanel({
  job,
  suspicious,
  onStart,
  onDismiss,
  onOpenFolder,
}: Props) {
  if (!job || job.status === "idle") {
    return (
      <AnalyzePrompt
        onStart={onStart}
        onDismiss={onDismiss}
        suspicious={suspicious}
      />
    );
  }

  if (job.status === "running") {
    return <AnalyzeRunning progress={job.progress} />;
  }

  if (job.status === "error") {
    return (
      <div className="mt-3 rounded-md border border-accent-danger/30 bg-accent-danger/10 px-3 py-2 text-xs text-accent-danger">
        Analysis failed: {job.error ?? "unknown error"}
        <button className="btn-ghost ml-2" onClick={onStart}>
          Retry
        </button>
      </div>
    );
  }

  // done
  if (!job.report) return null;
  return (
    <AnalysisReportView
      report={job.report}
      duration={
        job.startedAt && job.finishedAt
          ? job.finishedAt - job.startedAt
          : job.report.duration_ms
      }
      onOpenFolder={onOpenFolder}
      onDismiss={onDismiss}
    />
  );
}

function AnalyzePrompt({
  onStart,
  onDismiss,
  suspicious,
}: {
  onStart: () => void;
  onDismiss: () => void;
  suspicious: boolean;
}) {
  if (!suspicious) {
    return (
      <motion.div
        initial={{ opacity: 0, y: 4 }}
        animate={{ opacity: 1, y: 0 }}
        className="mt-3 flex items-center justify-between gap-3 rounded-md border border-border bg-bg px-3 py-2"
      >
        <div className="min-w-0 flex-1">
          <div className="text-xs font-medium text-fg">
            Forensic analysis
          </div>
          <div className="mt-0.5 text-xs text-fg-muted">
            Scan the container's metadata files for tampering indicators
            (unexpected executables, XML injection, hidden archives). Safe and
            fast — encrypted NCA content is skipped.
          </div>
        </div>
        <button
          className="shrink-0 rounded border border-border-strong bg-bg-elevated px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:bg-bg-hover"
          onClick={onStart}
        >
          Run
        </button>
      </motion.div>
    );
  }
  return (
    <motion.div
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      className="mt-3 flex items-start gap-3 rounded-md border border-accent-warning/30 bg-accent-warning/5 px-3 py-2.5"
    >
      <div className="mt-0.5 text-accent-warning">
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
          <path
            d="M8 1.5l7 13H1l7-13zM8 6v4M8 12v.5"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium text-fg">
          Verification flagged issues — run forensic analysis?
        </div>
        <div className="mt-0.5 text-xs text-fg-muted">
          Extract metadata files and scan for unexpected executables, script
          content, tampered XML, and other tampering indicators. Safe —
          encrypted NCA content is skipped.
        </div>
        <div className="mt-2 flex gap-1.5">
          <button
            className="rounded bg-fg px-2.5 py-1 text-xs font-medium text-bg transition-colors hover:bg-fg-muted"
            onClick={onStart}
          >
            Analyze
          </button>
          <button className="btn-ghost" onClick={onDismiss}>
            Dismiss
          </button>
        </div>
      </div>
    </motion.div>
  );
}

function AnalyzeRunning({ progress }: { progress: number }) {
  return (
    <div className="mt-3 rounded-md border border-border bg-bg px-3 py-2.5">
      <div className="flex items-center gap-2 text-xs text-fg-muted">
        <div className="spinner" />
        <span>Analyzing container...</span>
      </div>
      <div className="mt-2 h-[2px] w-full overflow-hidden rounded-full bg-border">
        <motion.div
          className="h-full bg-fg"
          initial={{ width: 0 }}
          animate={{ width: `${Math.max(5, progress * 100)}%` }}
          transition={{ duration: 0.2 }}
        />
      </div>
    </div>
  );
}

function AnalysisReportView({
  report,
  duration,
  onOpenFolder,
  onDismiss,
}: {
  report: AnalysisReport;
  duration: number;
  onOpenFolder: (path: string) => void;
  onDismiss: () => void;
}) {
  const bySeverity = groupBy(report.findings, (f) => f.severity);
  const order: AnalysisSeverity[] = ["critical", "suspicious", "warn", "info"];

  return (
    <motion.div
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      className="mt-3 space-y-2.5"
    >
      <VerdictHeader verdict={report.summary.verdict} />

      <div className="grid grid-cols-2 gap-2 rounded-md border border-border bg-bg px-3 py-2 text-xs sm:grid-cols-4">
        <Stat label="Entries" value={String(report.summary.total_entries)} />
        <Stat label="Scanned" value={String(report.summary.analyzed_files)} />
        <Stat
          label="Unexpected"
          value={String(report.summary.unexpected_entries)}
          danger={report.summary.unexpected_entries > 0}
        />
        <Stat
          label="Exec/Script"
          value={String(report.summary.executable_content)}
          danger={report.summary.executable_content > 0}
        />
      </div>

      {report.findings.length === 0 ? (
        <div className="rounded-md border border-border bg-bg px-3 py-2 text-xs text-fg-muted">
          No anomalies detected in the scanned metadata files.
        </div>
      ) : (
        <div className="space-y-2">
          {order.map((sev) => {
            const items = bySeverity[sev];
            if (!items || items.length === 0) return null;
            return (
              <FindingGroup key={sev} severity={sev} findings={items} />
            );
          })}
        </div>
      )}

      <div className="flex items-center justify-between gap-2 pt-1 text-xs text-fg-subtle">
        <span>
          Extracted to{" "}
          <span className="font-mono text-fg-muted">{report.extracted_to}</span>
          {" · "}
          {formatDuration(duration)}
        </span>
        <div className="flex gap-1">
          <button
            className="btn-ghost"
            onClick={() => onOpenFolder(report.extracted_to)}
          >
            Open folder
          </button>
          <button className="btn-ghost" onClick={onDismiss}>
            Close
          </button>
        </div>
      </div>
    </motion.div>
  );
}

function VerdictHeader({ verdict }: { verdict: AnalysisVerdict }) {
  const config: Record<
    AnalysisVerdict,
    { label: string; bg: string; text: string; border: string; desc: string }
  > = {
    clean: {
      label: "Clean",
      bg: "bg-accent-success/10",
      text: "text-accent-success",
      border: "border-accent-success/30",
      desc: "No tampering indicators found in the scanned files.",
    },
    notable: {
      label: "Notable",
      bg: "bg-accent-warning/5",
      text: "text-accent-warning",
      border: "border-accent-warning/30",
      desc: "Minor anomalies, likely benign but worth reviewing.",
    },
    suspicious: {
      label: "Suspicious",
      bg: "bg-accent-warning/10",
      text: "text-accent-warning",
      border: "border-accent-warning/40",
      desc: "Possible tampering or unusual content detected.",
    },
    likely_tampered: {
      label: "Likely tampered",
      bg: "bg-accent-danger/10",
      text: "text-accent-danger",
      border: "border-accent-danger/40",
      desc: "Malware or tampering indicators detected. Do not run or install.",
    },
  };
  const c = config[verdict];
  return (
    <div
      className={["rounded-md border px-3 py-2.5", c.bg, c.border].join(" ")}
    >
      <div className={["text-xs font-semibold uppercase tracking-wider", c.text].join(" ")}>
        Verdict · {c.label}
      </div>
      <div className="mt-0.5 text-xs text-fg-muted">{c.desc}</div>
    </div>
  );
}

function FindingGroup({
  severity,
  findings,
}: {
  severity: AnalysisSeverity;
  findings: AnalysisFinding[];
}) {
  const label =
    severity === "critical"
      ? "Critical"
      : severity === "suspicious"
        ? "Suspicious"
        : severity === "warn"
          ? "Warnings"
          : "Info";
  const color =
    severity === "critical" || severity === "suspicious"
      ? "text-accent-danger"
      : severity === "warn"
        ? "text-accent-warning"
        : "text-fg-muted";
  return (
    <div>
      <div
        className={[
          "mb-1 text-[10px] font-semibold uppercase tracking-wider",
          color,
        ].join(" ")}
      >
        {label} ({findings.length})
      </div>
      <div className="space-y-1">
        <AnimatePresence initial={false}>
          {findings.map((f, i) => (
            <FindingRow key={i} finding={f} />
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
}

function FindingRow({ finding }: { finding: AnalysisFinding }) {
  const severityColor =
    finding.severity === "critical"
      ? "bg-accent-danger/15 text-accent-danger"
      : finding.severity === "suspicious"
        ? "bg-accent-warning/15 text-accent-warning"
        : finding.severity === "warn"
          ? "bg-accent-warning/10 text-accent-warning"
          : "bg-fg-muted/10 text-fg-muted";

  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: 2 }}
      animate={{ opacity: 1, y: 0 }}
      className="rounded-md border border-border bg-bg px-3 py-2"
    >
      <div className="flex items-start gap-2">
        <span
          className={[
            "shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide",
            severityColor,
          ].join(" ")}
        >
          {finding.severity}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            {finding.file_name && (
              <span className="truncate font-mono text-xs text-fg">
                {finding.file_name}
              </span>
            )}
            <span className="text-[10px] uppercase tracking-wide text-fg-subtle">
              {finding.category.replace(/_/g, " ")}
            </span>
          </div>
          <div className="mt-0.5 text-xs text-fg-muted">{finding.message}</div>
          {finding.details && (
            <div className="mt-1 truncate font-mono text-[11px] text-fg-subtle">
              {finding.details}
            </div>
          )}
        </div>
      </div>
    </motion.div>
  );
}

function Stat({
  label,
  value,
  danger,
}: {
  label: string;
  value: string;
  danger?: boolean;
}) {
  return (
    <div>
      <div className="text-[10px] uppercase tracking-wider text-fg-subtle">
        {label}
      </div>
      <div
        className={[
          "text-sm font-semibold tabular-nums",
          danger ? "text-accent-danger" : "text-fg",
        ].join(" ")}
      >
        {value}
      </div>
    </div>
  );
}

function groupBy<T, K extends string>(
  arr: T[],
  keyFn: (t: T) => K,
): Record<K, T[]> {
  const out = {} as Record<K, T[]>;
  for (const it of arr) {
    const k = keyFn(it);
    if (!out[k]) out[k] = [];
    out[k].push(it);
  }
  return out;
}
