import { motion } from "framer-motion";
import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type {
  CompareEntry,
  CompareEntryStatus,
  CompareJob,
  CompareSide,
  CompareVerdict,
} from "../types";
import { formatBytes, formatDuration } from "../lib/format";

interface Props {
  job: CompareJob | null;
  onStart: (left: string, right: string) => void;
  onReset: () => void;
}

export function ComparePanel({ job, onStart, onReset }: Props) {
  const [left, setLeft] = useState<string | null>(null);
  const [right, setRight] = useState<string | null>(null);

  const running = job?.status === "running";
  const done = job?.status === "done";
  const result = job?.result ?? null;

  const handleRun = () => {
    if (left && right) onStart(left, right);
  };

  const handleClear = () => {
    setLeft(null);
    setRight(null);
    onReset();
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-baseline justify-between">
        <div>
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Compare
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            {done && result
              ? "Result"
              : running
                ? "Comparing..."
                : "Pick two files"}
          </h2>
        </div>
        {(left || right || job) && (
          <button className="btn-ghost" onClick={handleClear}>
            Clear
          </button>
        )}
      </div>

      {!result && (
        <div className="grid grid-cols-2 gap-3">
          <FileSlot
            label="Left"
            path={job?.leftPath ?? left}
            disabled={running}
            onPick={setLeft}
          />
          <FileSlot
            label="Right"
            path={job?.rightPath ?? right}
            disabled={running}
            onPick={setRight}
          />
        </div>
      )}

      {!result && !running && (
        <div className="flex justify-end">
          <button
            className="btn-primary"
            disabled={!left || !right || left === right}
            onClick={handleRun}
            title={
              !left || !right
                ? "Pick a file on each side"
                : left === right
                  ? "Files are the same path"
                  : ""
            }
          >
            Compare
          </button>
        </div>
      )}

      {running && job && (
        <div className="card flex items-center gap-3 px-4 py-3">
          <div className="spinner" />
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm text-fg">
              {job.leftName}{" "}
              <span className="text-fg-subtle">vs</span> {job.rightName}
            </div>
            <div className="mt-2 h-[2px] w-full overflow-hidden rounded-full bg-border">
              <motion.div
                className="h-full bg-fg"
                initial={{ width: 0 }}
                animate={{ width: `${Math.max(5, job.progress * 100)}%` }}
                transition={{ duration: 0.2 }}
              />
            </div>
          </div>
        </div>
      )}

      {job?.status === "error" && (
        <div className="card border-accent-danger/40 px-4 py-3 text-sm text-accent-danger">
          {job.error}
        </div>
      )}

      {result && (
        <div className="flex flex-col gap-4">
          <VerdictHeader
            verdict={result.verdict}
            duration_ms={result.duration_ms}
          />
          <div className="grid grid-cols-2 gap-3">
            <SidePanel side={result.left} label="Left" />
            <SidePanel side={result.right} label="Right" />
          </div>
          <SummaryRow
            identical={result.summary.identical}
            differing={result.summary.differing}
            onlyLeft={result.summary.only_left}
            onlyRight={result.summary.only_right}
            total={result.summary.total_unique}
          />
          {result.notes.length > 0 && (
            <div className="card px-3 py-2 text-xs text-fg-muted">
              {result.notes.map((n, i) => (
                <div key={i}>· {n}</div>
              ))}
            </div>
          )}
          <EntryTable entries={result.entries} />
        </div>
      )}
    </div>
  );
}

function FileSlot({
  label,
  path,
  disabled,
  onPick,
}: {
  label: string;
  path: string | null;
  disabled: boolean;
  onPick: (p: string) => void;
}) {
  const handleBrowse = async () => {
    const sel = await open({
      multiple: false,
      filters: [
        {
          name: "Switch files",
          extensions: ["nsp", "xci", "nca", "nsx"],
        },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (!sel) return;
    const p = Array.isArray(sel) ? sel[0] : sel;
    if (typeof p === "string") onPick(p);
  };

  const fileName = path
    ? path.slice(Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\")) + 1)
    : null;

  return (
    <div
      className={[
        "card flex flex-col gap-2 px-4 py-4 transition-colors",
        path
          ? "border-border-strong"
          : "border-dashed border-border-strong/70",
      ].join(" ")}
      style={{ borderStyle: path ? "solid" : "dashed" }}
    >
      <div className="text-xs uppercase tracking-wider text-fg-subtle">
        {label}
      </div>
      {path ? (
        <div className="min-w-0">
          <div className="truncate text-sm font-medium text-fg" title={path}>
            {fileName}
          </div>
          <div className="mt-0.5 truncate font-mono text-[11px] text-fg-subtle">
            {path}
          </div>
        </div>
      ) : (
        <div className="text-xs text-fg-muted">No file selected.</div>
      )}
      <div className="mt-1">
        <button
          className="btn-ghost"
          disabled={disabled}
          onClick={handleBrowse}
        >
          {path ? "Change..." : "Browse..."}
        </button>
      </div>
    </div>
  );
}

function VerdictHeader({
  verdict,
  duration_ms,
}: {
  verdict: CompareVerdict;
  duration_ms: number;
}) {
  const v = VERDICT_LABEL[verdict];
  return (
    <div
      className={[
        "card flex items-center justify-between px-4 py-3",
        v.tone,
      ].join(" ")}
    >
      <div className="flex items-center gap-3">
        <span
          className={[
            "h-2 w-2 rounded-full",
            v.dot,
          ].join(" ")}
        />
        <div>
          <div className="text-sm font-medium text-fg">{v.title}</div>
          <div className="text-xs text-fg-muted">{v.description}</div>
        </div>
      </div>
      <div className="text-xs text-fg-subtle">
        {formatDuration(duration_ms)}
      </div>
    </div>
  );
}

const VERDICT_LABEL: Record<
  CompareVerdict,
  { title: string; description: string; tone: string; dot: string }
> = {
  byte_identical: {
    title: "Byte-identical",
    description:
      "Every entry matches in name, size, and SHA-256. The two containers are interchangeable.",
    tone: "border-accent-success/30 bg-accent-success/[0.06]",
    dot: "bg-accent-success",
  },
  same_title_same_version_differs: {
    title: "Same title, same version — content differs",
    description:
      "Both report the same Title ID and version, but content bytes differ. Strong tampering signal unless one is a re-dump.",
    tone: "border-accent-danger/35 bg-accent-danger/[0.06]",
    dot: "bg-accent-danger",
  },
  same_title_different_version: {
    title: "Same title, different version",
    description:
      "Same base Title ID. The two files are different revisions or a base/update pair.",
    tone: "border-accent-warning/30 bg-accent-warning/[0.06]",
    dot: "bg-accent-warning",
  },
  different_titles: {
    title: "Different titles",
    description: "The two files are unrelated content.",
    tone: "",
    dot: "bg-fg-muted",
  },
  inconclusive: {
    title: "Inconclusive",
    description:
      "Couldn't parse CNMT on at least one side (often: keys.txt not loaded). Diff below is structural only.",
    tone: "",
    dot: "bg-fg-muted",
  },
};

function SidePanel({ side, label }: { side: CompareSide; label: string }) {
  const t = side.title;
  return (
    <div className="card px-4 py-3">
      <div className="flex items-baseline justify-between">
        <span className="text-xs uppercase tracking-wider text-fg-subtle">
          {label}
        </span>
        <span className="text-[10px] uppercase tracking-wider text-fg-subtle">
          {side.kind}
        </span>
      </div>
      <div
        className="mt-1 truncate text-sm font-medium text-fg"
        title={side.path}
      >
        {side.file_name}
      </div>
      <div className="mt-0.5 text-xs text-fg-muted">
        {formatBytes(side.size)} · {side.entry_count} entr
        {side.entry_count === 1 ? "y" : "ies"}
      </div>
      {t ? (
        <div className="mt-2 space-y-0.5 text-xs">
          {t.title_name && (
            <div className="truncate text-fg" title={t.title_name}>
              {t.title_name}
            </div>
          )}
          <div className="font-mono text-[11px] text-fg-muted">
            {t.title_id} · {t.title_version} ({t.meta_type})
          </div>
          {t.publisher && (
            <div className="text-[11px] text-fg-muted">{t.publisher}</div>
          )}
        </div>
      ) : (
        <div className="mt-2 text-[11px] text-fg-subtle">
          No CNMT title info.
        </div>
      )}
      {side.structural_errors.length > 0 && (
        <div className="mt-2 space-y-0.5 text-[11px] text-accent-danger">
          {side.structural_errors.map((e, i) => (
            <div key={i}>· {e}</div>
          ))}
        </div>
      )}
    </div>
  );
}

function SummaryRow({
  identical,
  differing,
  onlyLeft,
  onlyRight,
  total,
}: {
  identical: number;
  differing: number;
  onlyLeft: number;
  onlyRight: number;
  total: number;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
      <span className="text-fg-subtle">{total} unique entries:</span>
      <Pill tone="success" label="identical" value={identical} />
      <Pill tone="danger" label="differ" value={differing} />
      <Pill tone="warning" label="only left" value={onlyLeft} />
      <Pill tone="warning" label="only right" value={onlyRight} />
    </div>
  );
}

function Pill({
  tone,
  label,
  value,
}: {
  tone: "success" | "danger" | "warning" | "muted";
  label: string;
  value: number;
}) {
  const cls =
    value === 0
      ? "border-border bg-bg-elevated text-fg-subtle"
      : tone === "success"
        ? "border-accent-success/30 bg-accent-success/[0.08] text-accent-success"
        : tone === "danger"
          ? "border-accent-danger/30 bg-accent-danger/[0.08] text-accent-danger"
          : tone === "warning"
            ? "border-accent-warning/30 bg-accent-warning/[0.08] text-accent-warning"
            : "border-border bg-bg-elevated text-fg-muted";
  return (
    <span
      className={["inline-flex items-center gap-1 rounded-full border px-2 py-0.5", cls].join(
        " ",
      )}
    >
      <span className="font-mono">{value}</span>
      <span className="text-[10px] uppercase tracking-wider">{label}</span>
    </span>
  );
}

function EntryTable({ entries }: { entries: CompareEntry[] }) {
  if (entries.length === 0) {
    return (
      <div className="card px-4 py-3 text-xs text-fg-muted">
        Both containers are empty.
      </div>
    );
  }
  return (
    <div className="card overflow-hidden">
      <div className="grid grid-cols-[2.2fr_4rem_5.5rem_5.5rem_6.5rem] items-center gap-3 border-b border-border bg-bg-elevated/40 px-3 py-2 text-[10px] uppercase tracking-wider text-fg-subtle">
        <div>Entry</div>
        <div className="text-right">Type</div>
        <div className="text-right">Left</div>
        <div className="text-right">Right</div>
        <div className="text-right">Status</div>
      </div>
      <div className="divide-y divide-border">
        {entries.map((e, i) => (
          <EntryRow key={i} entry={e} />
        ))}
      </div>
    </div>
  );
}

function EntryRow({ entry }: { entry: CompareEntry }) {
  const [open, setOpen] = useState(false);
  const expandable =
    entry.status === "hash_differs" ||
    entry.status === "size_differs" ||
    entry.status === "identical";
  return (
    <div>
      <button
        className={[
          "grid w-full grid-cols-[2.2fr_4rem_5.5rem_5.5rem_6.5rem] items-center gap-3 px-3 py-2 text-left transition-colors",
          expandable ? "hover:bg-bg-hover" : "cursor-default",
        ].join(" ")}
        onClick={() => expandable && setOpen((v) => !v)}
      >
        <div className="min-w-0">
          <div className="truncate font-mono text-[11px] text-fg" title={entry.name}>
            {entry.name}
          </div>
        </div>
        <div className="text-right text-[10px] uppercase tracking-wider text-fg-subtle">
          {entry.category}
        </div>
        <div className="text-right font-mono text-[11px] text-fg-muted">
          {entry.left_size != null ? formatBytes(entry.left_size) : "—"}
        </div>
        <div className="text-right font-mono text-[11px] text-fg-muted">
          {entry.right_size != null ? formatBytes(entry.right_size) : "—"}
        </div>
        <div className="flex justify-end">
          <StatusPill status={entry.status} />
        </div>
      </button>
      {open && expandable && (
        <div className="space-y-1 bg-bg-elevated/40 px-3 py-2 font-mono text-[11px] text-fg-muted">
          <HashLine label="L" hash={entry.left_hash} />
          <HashLine label="R" hash={entry.right_hash} />
        </div>
      )}
    </div>
  );
}

function HashLine({ label, hash }: { label: string; hash: string | null }) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-fg-subtle">{label}</span>
      <span className="break-all text-fg-muted">{hash ?? "—"}</span>
    </div>
  );
}

function StatusPill({ status }: { status: CompareEntryStatus }) {
  const m: Record<
    CompareEntryStatus,
    { label: string; tone: string }
  > = {
    identical: {
      label: "identical",
      tone:
        "border-accent-success/30 bg-accent-success/[0.08] text-accent-success",
    },
    hash_differs: {
      label: "differs",
      tone: "border-accent-danger/30 bg-accent-danger/[0.08] text-accent-danger",
    },
    size_differs: {
      label: "size differs",
      tone: "border-accent-danger/30 bg-accent-danger/[0.08] text-accent-danger",
    },
    only_left: {
      label: "only left",
      tone:
        "border-accent-warning/30 bg-accent-warning/[0.08] text-accent-warning",
    },
    only_right: {
      label: "only right",
      tone:
        "border-accent-warning/30 bg-accent-warning/[0.08] text-accent-warning",
    },
  };
  const v = m[status];
  return (
    <span
      className={[
        "inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-wider",
        v.tone,
      ].join(" ")}
    >
      {v.label}
    </span>
  );
}
