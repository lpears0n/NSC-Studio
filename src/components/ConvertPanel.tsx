import { motion, AnimatePresence } from "framer-motion";
import { useState } from "react";
import type { ConvertJob, ConvertOp } from "../types";
import { DropZone } from "./DropZone";
import { formatBytes, formatDuration } from "../lib/format";

interface Props {
  jobs: ConvertJob[];
  onStart: (paths: string[], op: ConvertOp) => void;
  onClear: () => void;
  onRemove: (id: string) => void;
}

interface OpDef {
  id: ConvertOp;
  label: string;
  description: string;
  accept: "nsp" | "xci" | "any";
  available: boolean;
  reason?: string;
}

const OPS: OpDef[] = [
  {
    id: "xci_to_nsp",
    label: "XCI to NSP",
    description:
      "Repack the secure partition contents of an XCI as a standard NSP. Streaming copy, no re-encryption.",
    accept: "xci",
    available: true,
  },
  {
    id: "trim_xci",
    label: "Trim XCI",
    description:
      "Remove trailing 0xFF padding using ValidDataEndAddress (falls back to a reverse scan).",
    accept: "xci",
    available: true,
  },
  {
    id: "auto_rename",
    label: "Auto-rename",
    description:
      "Rewrite the file name as 'TitleName [TitleID][vVersion].ext' using CNMT + NACP.",
    accept: "any",
    available: true,
  },
  {
    id: "nsp_to_xci",
    label: "NSP to XCI",
    description:
      "Rebuild as XCI with HFS0 partitions and encrypted GamecardInfo. Not yet implemented.",
    accept: "nsp",
    available: false,
    reason: "Coming soon: XCI gamecard header + 4 HFS0 partitions rebuild.",
  },
  {
    id: "nsz_decompress",
    label: "NSZ to NSP",
    description:
      "Decompress every NCZ inside an NSZ back to a plain NCA and rebuild as a standard NSP.",
    accept: "any",
    available: true,
  },
  {
    id: "xcz_decompress",
    label: "XCZ to NSP",
    description:
      "Decompress an XCZ's secure partition to plain NCAs and emit a standard NSP. XCI rebuild is coming later.",
    accept: "any",
    available: true,
  },
];

export function ConvertPanel({ jobs, onStart, onClear, onRemove }: Props) {
  const [selectedOp, setSelectedOp] = useState<ConvertOp>("xci_to_nsp");

  const op = OPS.find((o) => o.id === selectedOp)!;
  const empty = jobs.length === 0;

  const subtitle =
    op.accept === "xci"
      ? "Drop an XCI file."
      : op.accept === "nsp"
        ? "Drop an NSP file."
        : "Drop an NSP or XCI file.";

  const handleFiles = (paths: string[]) => {
    if (!op.available) return;
    onStart(paths, op.id);
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-baseline justify-between">
        <div>
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Convert
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            {empty
              ? "Choose an operation"
              : `${jobs.length} job${jobs.length === 1 ? "" : "s"}`}
          </h2>
        </div>
        {!empty && (
          <button className="btn-ghost" onClick={onClear}>
            Clear
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2">
        {OPS.map((o) => (
          <button
            key={o.id}
            onClick={() => setSelectedOp(o.id)}
            className={[
              "group flex flex-col items-start gap-0.5 rounded-md border px-3 py-2 text-left transition-colors duration-150",
              selectedOp === o.id
                ? "border-accent/40 bg-accent/5"
                : "border-border bg-bg-elevated hover:border-border-strong",
              !o.available && "opacity-60",
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <div className="flex w-full items-center justify-between">
              <span className="text-sm font-medium text-fg">{o.label}</span>
              {!o.available && (
                <span className="rounded bg-bg px-1 py-0.5 text-[9px] uppercase tracking-wide text-fg-muted">
                  Soon
                </span>
              )}
            </div>
            <span className="text-xs leading-snug text-fg-muted">
              {o.description}
            </span>
          </button>
        ))}
      </div>

      {!op.available && op.reason && (
        <div className="rounded-md border border-border bg-bg-elevated px-3 py-2 text-xs text-fg-muted">
          {op.reason}
        </div>
      )}

      {empty ? (
        <div className="mt-2">
          <DropZone
            onFiles={handleFiles}
            title={op.available ? `Drop files for ${op.label}` : "Operation unavailable"}
            subtitle={subtitle}
          />
        </div>
      ) : (
        <div className="space-y-2">
          <AnimatePresence initial={false}>
            {jobs.map((job) => (
              <ConvertCard key={job.id} job={job} onRemove={onRemove} />
            ))}
          </AnimatePresence>
          <div className="pt-2">
            <DropZone onFiles={handleFiles} compact />
          </div>
        </div>
      )}
    </div>
  );
}

function ConvertCard({
  job,
  onRemove,
}: {
  job: ConvertJob;
  onRemove: (id: string) => void;
}) {
  const statusColor =
    job.status === "done"
      ? "text-accent-success"
      : job.status === "error"
        ? "text-accent-danger"
        : "text-fg";
  const statusLabel =
    job.status === "queued"
      ? "Queued"
      : job.status === "running"
        ? "Working..."
        : job.status === "error"
          ? "Failed"
          : "Done";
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
      <div className="flex items-center gap-3 px-4 py-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2">
            <span className="truncate text-sm font-medium text-fg">
              {job.fileName}
            </span>
            <span className="text-xs uppercase tracking-wide text-fg-subtle">
              {labelFor(job.op)}
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs text-fg-muted">
            <span className={statusColor}>{statusLabel}</span>
            {duration !== null && (
              <>
                <span className="text-fg-subtle">·</span>
                <span>{formatDuration(duration)}</span>
              </>
            )}
            {job.result && (
              <>
                <span className="text-fg-subtle">·</span>
                <span>
                  in {formatBytes(job.result.input_size)} → out{" "}
                  {formatBytes(job.result.output_size)}
                </span>
              </>
            )}
          </div>
          {job.result && (
            <div className="mt-1 truncate font-mono text-[11px] text-fg-muted">
              {job.result.output_path}
            </div>
          )}
          {job.result?.notes?.map((n, i) => (
            <div
              key={i}
              className="mt-0.5 text-[11px] text-fg-muted"
            >
              · {n}
            </div>
          ))}
          {job.error && (
            <div className="mt-1 text-xs text-accent-danger">{job.error}</div>
          )}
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
        <button
          className="rounded p-1 text-fg-subtle transition-colors hover:bg-bg hover:text-fg"
          onClick={() => onRemove(job.id)}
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
    </motion.div>
  );
}

function labelFor(op: ConvertOp): string {
  return OPS.find((o) => o.id === op)?.label ?? op;
}
