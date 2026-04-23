import { AnimatePresence, motion } from "framer-motion";
import type { ExtractJob } from "../types";
import { DropZone } from "./DropZone";
import { formatBytes, formatDuration } from "../lib/format";

interface Props {
  jobs: ExtractJob[];
  onAddMore: (paths: string[]) => void;
  onClear: () => void;
  onRemove: (id: string) => void;
}

export function ExtractPanel({ jobs, onAddMore, onClear, onRemove }: Props) {
  if (jobs.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center">
        <DropZone
          onFiles={onAddMore}
          title="Drop files to extract"
          subtitle="NSP or XCI. Contents unpacked to a sibling folder."
        />
      </div>
    );
  }

  const done = jobs.filter((j) => j.status === "done");
  const failed = jobs.filter((j) => j.status === "error").length;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-baseline justify-between">
        <div>
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Extraction
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            {jobs.length} file{jobs.length === 1 ? "" : "s"}
          </h2>
        </div>
        <div className="flex items-center gap-4 text-sm text-fg-muted">
          {done.length > 0 && (
            <span>
              <span className="text-accent-success">{done.length}</span>{" "}
              complete
            </span>
          )}
          {failed > 0 && (
            <span>
              <span className="text-accent-danger">{failed}</span> failed
            </span>
          )}
          <button className="btn-ghost" onClick={onClear}>
            Clear
          </button>
        </div>
      </div>

      <div className="space-y-2">
        <AnimatePresence initial={false}>
          {jobs.map((job) => (
            <ExtractCard key={job.id} job={job} onRemove={onRemove} />
          ))}
        </AnimatePresence>
      </div>

      <DropZone onFiles={onAddMore} compact />
    </div>
  );
}

function ExtractCard({
  job,
  onRemove,
}: {
  job: ExtractJob;
  onRemove: (id: string) => void;
}) {
  const statusLabel =
    job.status === "queued"
      ? "Queued"
      : job.status === "running"
        ? "Extracting..."
        : job.status === "error"
          ? "Failed"
          : "Done";

  const statusColor =
    job.status === "done"
      ? "text-accent-success"
      : job.status === "error"
        ? "text-accent-danger"
        : job.status === "running"
          ? "text-fg"
          : "text-fg-muted";

  const duration =
    job.startedAt && job.finishedAt ? job.finishedAt - job.startedAt : null;

  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, scale: 0.98 }}
      transition={{ duration: 0.15, ease: [0.22, 1, 0.36, 1] }}
      className="card px-4 py-3"
    >
      <div className="flex items-center gap-3">
        <div className="flex h-7 w-7 items-center justify-center">
          {job.status === "running" && <div className="spinner" />}
          {job.status === "done" && (
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" className="text-accent-success">
              <circle cx="8" cy="8" r="6.5" stroke="currentColor" strokeWidth="1.3" />
              <path d="M5 8l2 2 4-4" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          )}
          {job.status === "queued" && (
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" className="text-fg-subtle">
              <circle cx="7" cy="7" r="5.5" stroke="currentColor" strokeWidth="1.2" />
              <path d="M7 4v3l2 1" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
            </svg>
          )}
          {job.status === "error" && (
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" className="text-accent-danger">
              <circle cx="8" cy="8" r="6.5" stroke="currentColor" strokeWidth="1.3" />
              <path d="M5.5 5.5l5 5M10.5 5.5l-5 5" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
            </svg>
          )}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-medium text-fg">
            {job.fileName}
          </div>
          <div className="flex items-center gap-2 text-xs text-fg-muted">
            <span className={statusColor}>{statusLabel}</span>
            {job.result && (
              <>
                <Dot />
                <span>{job.result.files.length} files</span>
                <Dot />
                <span>{formatBytes(job.result.total_bytes)}</span>
              </>
            )}
            {duration !== null && (
              <>
                <Dot />
                <span>{formatDuration(duration)}</span>
              </>
            )}
          </div>
          <div className="mt-0.5 truncate font-mono text-[11px] text-fg-subtle">
            {job.outputDir}
          </div>
          {job.status === "running" && (
            <div className="mt-2 h-[2px] w-full overflow-hidden rounded-full bg-border">
              <motion.div
                className="h-full bg-fg"
                initial={{ width: 0 }}
                animate={{ width: `${Math.max(2, job.progress * 100)}%` }}
                transition={{ duration: 0.2 }}
              />
            </div>
          )}
          {job.error && (
            <div className="mt-1 text-xs text-accent-danger">{job.error}</div>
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

function Dot() {
  return <span className="text-fg-subtle">·</span>;
}
