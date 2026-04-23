import { AnimatePresence } from "framer-motion";
import { FileCard } from "./FileCard";
import { DropZone } from "./DropZone";
import type { AnalyzeJob, VerifyJob } from "../types";

interface Props {
  jobs: VerifyJob[];
  onAddMore: (paths: string[]) => void;
  onClear: () => void;
  onRemove: (id: string) => void;
  deepVerify: boolean;
  onDeepVerifyChange: (v: boolean) => void;
  analyzeJobs: Record<string, AnalyzeJob>;
  analyzeDismissed: Set<string>;
  onAnalyzeStart: (jobId: string, filePath: string) => void;
  onAnalyzeDismiss: (jobId: string) => void;
  onAnalyzeOpenFolder: (path: string) => void;
}

export function VerifyPanel({
  jobs,
  onAddMore,
  onClear,
  onRemove,
  deepVerify,
  onDeepVerifyChange,
  analyzeJobs,
  analyzeDismissed,
  onAnalyzeStart,
  onAnalyzeDismiss,
  onAnalyzeOpenFolder,
}: Props) {
  const done = jobs.filter((j) => j.status === "done");
  const valid = done.filter((j) => j.result?.valid).length;
  const invalid = done.length - valid;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-baseline justify-between">
        <div>
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Verification
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            {jobs.length} file{jobs.length === 1 ? "" : "s"}
          </h2>
        </div>
        <div className="flex items-center gap-4 text-sm text-fg-muted">
          <DeepToggleInline
            value={deepVerify}
            onChange={onDeepVerifyChange}
          />
          {valid > 0 && (
            <span>
              <span className="text-accent-success">{valid}</span> valid
            </span>
          )}
          {invalid > 0 && (
            <span>
              <span className="text-accent-danger">{invalid}</span> invalid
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
            <FileCard
              key={job.id}
              job={job}
              onRemove={onRemove}
              analyzeJob={analyzeJobs[job.id]}
              analyzeDismissed={analyzeDismissed.has(job.id)}
              onAnalyzeStart={() => onAnalyzeStart(job.id, job.path)}
              onAnalyzeDismiss={() => onAnalyzeDismiss(job.id)}
              onAnalyzeOpenFolder={onAnalyzeOpenFolder}
            />
          ))}
        </AnimatePresence>
      </div>

      <DropZone onFiles={onAddMore} compact />
    </div>
  );
}

function DeepToggleInline({
  value,
  onChange,
}: {
  value: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onChange(!value)}
      className={[
        "rounded-md px-2.5 py-1 text-xs font-medium transition-colors duration-150",
        value
          ? "bg-accent/12 text-accent ring-1 ring-inset ring-accent/25"
          : "text-fg-muted hover:bg-bg-hover hover:text-fg",
      ].join(" ")}
      title="Deep verify: CNMT content hashes + IVFC/PFS0 hash trees + NACP. Applied to new files."
      aria-pressed={value}
    >
      <span className="mr-1 inline-block text-[10px] tracking-wider">
        {value ? "ON" : "OFF"}
      </span>
      Deep verify
    </button>
  );
}
