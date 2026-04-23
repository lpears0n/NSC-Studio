import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import type { SweepItem, SweepSnapshot, SweepItemStatus } from "../types";
import { formatBytes, formatDuration } from "../lib/format";
import { buildVerdict } from "../lib/verdict";

interface Props {
  snapshot: SweepSnapshot | null;
  onStart: (folder: string, settleMs: number, deep: boolean) => Promise<void>;
  onStop: () => Promise<void>;
  onExportCsv: (outputPath: string) => Promise<string>;
}

type ResultsFilter = "all" | "valid" | "warn" | "invalid" | "error";

export function SweepPanel({ snapshot, onStart, onStop, onExportCsv }: Props) {
  const [folder, setFolder] = useState<string>("");
  const [settleSec, setSettleSec] = useState<number>(30);
  const [deep, setDeep] = useState<boolean>(true);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState<ResultsFilter>("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reportRef = useRef<HTMLDivElement | null>(null);

  const isRunning =
    snapshot && (snapshot.status === "arming" || snapshot.status === "scanning");
  const isDone =
    snapshot && (snapshot.status === "done" || snapshot.status === "stopped");

  const summary = useMemo(() => summarize(snapshot?.items ?? []), [snapshot]);

  const pickFolder = async () => {
    try {
      const selected = (await openDialog({
        directory: true,
        multiple: false,
        title: "Select folder to watch",
      })) as string | null;
      if (selected) setFolder(selected);
    } catch (err) {
      console.error(err);
    }
  };

  const handleStart = async () => {
    if (!folder) return;
    setBusy(true);
    setError(null);
    try {
      await onStart(folder, Math.max(1, settleSec) * 1000, deep);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      await onStop();
    } finally {
      setBusy(false);
    }
  };

  const handleExportCsv = async () => {
    try {
      const out = (await saveDialog({
        title: "Save sweep results as CSV",
        defaultPath: `sweep-${new Date().toISOString().replace(/[:.]/g, "-")}.csv`,
        filters: [{ name: "CSV", extensions: ["csv"] }],
      })) as string | null;
      if (!out) return;
      await onExportCsv(out);
    } catch (err) {
      setError(String(err));
    }
  };

  const handlePrint = () => {
    // Uses the webview's native print dialog. On Windows this exposes
    // "Microsoft Print to PDF"; on macOS and Linux the dialog has a
    // "Save as PDF" option. Same code path, no extra Rust crate needed.
    window.print();
  };

  const filteredItems = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.items.filter((it) => matchesFilter(it, filter));
  }, [snapshot, filter]);

  if (!snapshot) {
    return (
      <SetupView
        folder={folder}
        settleSec={settleSec}
        deep={deep}
        busy={busy}
        error={error}
        onPickFolder={pickFolder}
        onFolderChange={setFolder}
        onSettleChange={setSettleSec}
        onDeepChange={setDeep}
        onStart={handleStart}
      />
    );
  }

  return (
    <div className="flex flex-col gap-4" ref={reportRef}>
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Sweep
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            {snapshot.watch_folder}
          </h2>
          <div className="mt-1 text-xs text-fg-muted">
            Settle {Math.round(snapshot.settle_ms / 1000)}s
            {snapshot.deep ? " - Deep verify" : " - Quick verify"}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <StatusPill status={snapshot.status} />
          <div className="flex items-center gap-2" data-no-print>
            {isRunning ? (
              <button
                className="btn-ghost"
                onClick={handleStop}
                disabled={busy}
                title="Stop sweep and reset"
              >
                Stop
              </button>
            ) : (
              <>
                <button
                  className="btn-ghost"
                  onClick={handleExportCsv}
                  disabled={!isDone || summary.total === 0}
                  title="Export CSV"
                >
                  Export CSV
                </button>
                <button
                  className="btn-ghost"
                  onClick={handlePrint}
                  disabled={!isDone || summary.total === 0}
                  title="Save as PDF via print dialog"
                >
                  Save PDF
                </button>
                <button
                  className="btn-primary"
                  onClick={handleStop}
                  disabled={busy}
                  title="Close and start a new sweep"
                >
                  New sweep
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {snapshot.status === "arming" && (
        <ArmingBanner snapshot={snapshot} />
      )}

      {snapshot.status !== "arming" && (
        <>
          <SummaryBar
            summary={summary}
            filter={filter}
            onFilterChange={setFilter}
          />
          <ResultsGrid
            items={filteredItems}
            expanded={expanded}
            onToggle={(id) => setExpanded((cur) => (cur === id ? null : id))}
          />
        </>
      )}

      {snapshot.error && (
        <div className="card p-3 text-xs text-accent-danger">
          {snapshot.error}
        </div>
      )}
    </div>
  );
}

function SetupView(props: {
  folder: string;
  settleSec: number;
  deep: boolean;
  busy: boolean;
  error: string | null;
  onPickFolder: () => void;
  onFolderChange: (s: string) => void;
  onSettleChange: (n: number) => void;
  onDeepChange: (v: boolean) => void;
  onStart: () => void;
}) {
  const ready = props.folder.length > 0 && !props.busy;
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-6">
      <div className="card max-w-[560px] w-full p-6">
        <div className="flex flex-col gap-1">
          <div className="text-xs uppercase tracking-wider text-fg-subtle">
            Blast-radius sweep
          </div>
          <h2 className="text-xl font-medium tracking-tight">
            Watch a folder. Auto deep-verify when downloads go quiet.
          </h2>
          <p className="mt-2 text-sm text-fg-muted leading-relaxed">
            Pick a folder to watch. NSC Studio monitors new file activity,
            waits for the quiet period to pass, then deep-verifies every
            NSP, XCI, NSZ, and XCZ inside. Export CSV or save as PDF when
            it's done.
          </p>
        </div>

        <div className="mt-5 flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <label className="text-xs font-medium text-fg">Watch folder</label>
            <div className="flex items-center gap-2">
              <input
                className="flex-1 rounded-md border border-border bg-bg-elevated px-3 py-2 text-sm text-fg outline-none focus:border-border-strong"
                placeholder="Choose a folder..."
                value={props.folder}
                onChange={(e) => props.onFolderChange(e.target.value)}
              />
              <button
                className="btn-ghost"
                onClick={props.onPickFolder}
                type="button"
              >
                Browse
              </button>
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <label className="text-xs font-medium text-fg">
              Quiet period (seconds)
            </label>
            <input
              type="number"
              min={1}
              max={3600}
              className="w-28 rounded-md border border-border bg-bg-elevated px-3 py-2 text-sm text-fg outline-none focus:border-border-strong"
              value={props.settleSec}
              onChange={(e) => props.onSettleChange(Number(e.target.value) || 1)}
            />
            <span className="text-xs text-fg-muted">
              Scanning begins after this many seconds without any new file
              activity in the folder.
            </span>
          </div>

          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-1"
              checked={props.deep}
              onChange={(e) => props.onDeepChange(e.target.checked)}
            />
            <div className="flex flex-col">
              <span className="text-xs font-medium text-fg">
                Deep verify every file
              </span>
              <span className="text-xs text-fg-muted leading-relaxed">
                Parse CNMT, hash every NCA body, and verify PFS0/IVFC hash
                trees. Slower but definitive. Recommended.
              </span>
            </div>
          </label>

          {props.error && (
            <div className="rounded-md border border-accent-danger/40 bg-accent-danger/10 px-3 py-2 text-xs text-accent-danger">
              {props.error}
            </div>
          )}

          <button
            className="btn-primary mt-2"
            onClick={props.onStart}
            disabled={!ready}
          >
            {props.busy ? "Starting..." : "Arm sweep"}
          </button>
        </div>
      </div>
    </div>
  );
}

function ArmingBanner({ snapshot }: { snapshot: SweepSnapshot }) {
  // Backend polls every ~750ms. To avoid a jittery countdown (same
  // second shown twice, then skipping one) we anchor the reported value
  // to wall time here and let requestAnimationFrame smooth the display.
  // Re-anchor whenever the snapshot arrives with a new
  // seconds_until_scan, which also handles the case where a file drop
  // resets the timer on the backend.
  const backendMs = snapshot.ms_until_scan ?? (snapshot.seconds_until_scan ?? 0) * 1000;
  const anchorRef = useRef<{ deadline: number; reportedMs: number }>({
    deadline: Date.now() + backendMs,
    reportedMs: backendMs,
  });
  const [display, setDisplay] = useState<number>(backendMs / 1000);

  useEffect(() => {
    // Re-anchor the deadline on every backend update. Each poll gives
    // us ms-precision remaining time, so the anchor drifts by at most
    // the poll interval itself. Between polls we interpolate locally.
    anchorRef.current = {
      deadline: Date.now() + backendMs,
      reportedMs: backendMs,
    };
  }, [backendMs]);

  useEffect(() => {
    let raf = 0;
    const tick = () => {
      const remaining = Math.max(
        0,
        (anchorRef.current.deadline - Date.now()) / 1000,
      );
      setDisplay(remaining);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, []);

  return (
    <div className="card flex flex-col items-center justify-center gap-3 p-10 text-center">
      <div className="flex items-center gap-2 text-sm text-fg-muted">
        <span className="spinner" />
        <span>Watching for downloads</span>
      </div>
      <div className="text-5xl font-mono tracking-tight tabular-nums text-fg">
        {display.toFixed(1)}s
      </div>
      <div className="text-xs text-fg-muted max-w-[460px] leading-relaxed">
        Scan begins when the folder has been quiet for{" "}
        {Math.round(snapshot.settle_ms / 1000)} seconds. Drop any new file in
        and the timer resets.
      </div>
    </div>
  );
}

function StatusPill({ status }: { status: SweepSnapshot["status"] }) {
  const label = status[0].toUpperCase() + status.slice(1);
  const palette: Record<SweepSnapshot["status"], string> = {
    idle: "bg-bg-hover text-fg-muted",
    arming: "bg-accent-warning/15 text-accent-warning",
    scanning: "bg-accent/15 text-accent",
    done: "bg-accent-success/15 text-accent-success",
    stopped: "bg-bg-hover text-fg-muted",
    error: "bg-accent-danger/15 text-accent-danger",
  };
  return (
    <span
      className={`rounded px-2 py-0.5 text-xs font-medium ${palette[status]}`}
    >
      {label}
    </span>
  );
}

interface Summary {
  total: number;
  valid: number;
  warn: number;
  invalid: number;
  errored: number;
  inflight: number;
}

function summarize(items: SweepItem[]): Summary {
  const s: Summary = {
    total: items.length,
    valid: 0,
    warn: 0,
    invalid: 0,
    errored: 0,
    inflight: 0,
  };
  for (const it of items) {
    if (it.status === "error") {
      s.errored++;
      continue;
    }
    if (it.status !== "done") {
      s.inflight++;
      continue;
    }
    const verdict = it.result ? buildVerdict(it.result) : null;
    if (!it.result || !it.result.valid) {
      s.invalid++;
    } else if (verdict && (verdict.tone === "repack" || verdict.tone === "partial")) {
      s.warn++;
    } else {
      s.valid++;
    }
  }
  return s;
}

function matchesFilter(it: SweepItem, filter: ResultsFilter): boolean {
  if (filter === "all") return true;
  if (filter === "error") return it.status === "error";
  if (it.status !== "done") return false;
  const verdict = it.result ? buildVerdict(it.result) : null;
  const valid = it.result?.valid === true;
  if (filter === "valid") {
    return valid && (!verdict || (verdict.tone !== "repack" && verdict.tone !== "partial"));
  }
  if (filter === "warn") {
    return valid && !!verdict && (verdict.tone === "repack" || verdict.tone === "partial");
  }
  if (filter === "invalid") return !valid;
  return true;
}

function SummaryBar({
  summary,
  filter,
  onFilterChange,
}: {
  summary: Summary;
  filter: ResultsFilter;
  onFilterChange: (f: ResultsFilter) => void;
}) {
  const chips: Array<{ id: ResultsFilter; label: string; count: number; tone: string }> = [
    { id: "all", label: "All", count: summary.total, tone: "text-fg" },
    { id: "valid", label: "Valid", count: summary.valid, tone: "text-accent-success" },
    { id: "warn", label: "Warn", count: summary.warn, tone: "text-accent-warning" },
    { id: "invalid", label: "Invalid", count: summary.invalid, tone: "text-accent-danger" },
    { id: "error", label: "Errored", count: summary.errored, tone: "text-accent-danger" },
  ];
  return (
    <div className="flex items-center gap-1.5">
      {chips.map((c) => (
        <button
          key={c.id}
          onClick={() => onFilterChange(c.id)}
          className={[
            "rounded-md border px-2.5 py-1 text-xs transition-colors",
            filter === c.id
              ? "border-border-strong bg-bg-hover"
              : "border-border/60 bg-bg-elevated/60 hover:border-border hover:bg-bg-elevated",
          ].join(" ")}
        >
          <span className={c.tone}>{c.count}</span>
          <span className="ml-1.5 text-fg-muted">{c.label}</span>
        </button>
      ))}
      {summary.inflight > 0 && (
        <span className="ml-2 text-xs text-fg-muted">
          {summary.inflight} in progress
        </span>
      )}
    </div>
  );
}

function ResultsGrid({
  items,
  expanded,
  onToggle,
}: {
  items: SweepItem[];
  expanded: string | null;
  onToggle: (id: string) => void;
}) {
  if (items.length === 0) {
    return (
      <div className="card flex items-center justify-center py-10 text-sm text-fg-muted">
        Nothing to show yet.
      </div>
    );
  }
  return (
    <div className="card overflow-hidden">
      <div className="grid grid-cols-[1.5rem_minmax(0,1fr)_5rem_5rem_5rem_6rem] gap-2 border-b border-border bg-bg-elevated/40 px-3 py-2 text-xs font-medium uppercase tracking-wider text-fg-subtle">
        <div></div>
        <div>File</div>
        <div className="text-right">Kind</div>
        <div className="text-right">Size</div>
        <div className="text-right">Time</div>
        <div className="text-right">Status</div>
      </div>
      <div>
        {items.map((it) => (
          <ResultRow
            key={it.id}
            item={it}
            open={expanded === it.id}
            onToggle={() => onToggle(it.id)}
          />
        ))}
      </div>
    </div>
  );
}

function ResultRow({
  item,
  open,
  onToggle,
}: {
  item: SweepItem;
  open: boolean;
  onToggle: () => void;
}) {
  const verdict = item.result ? buildVerdict(item.result) : null;
  const tone = toneFor(item, verdict?.tone);
  const title = item.result?.title?.title_name ?? null;
  const titleId = item.result?.title?.title_id ?? null;
  return (
    <>
      <button
        onClick={onToggle}
        className="grid w-full grid-cols-[1.5rem_minmax(0,1fr)_5rem_5rem_5rem_6rem] gap-2 border-b border-border/60 px-3 py-2 text-left text-sm hover:bg-bg-hover"
      >
        <div className="flex items-center justify-center">
          <Chevron open={open} />
        </div>
        <div className="flex flex-col min-w-0">
          <span className="truncate font-medium text-fg">{item.file_name}</span>
          {title && (
            <span className="truncate text-xs text-fg-muted">
              {title}
              {titleId ? ` - ${titleId}` : ""}
            </span>
          )}
          {item.status !== "done" && item.status !== "error" && (
            <ProgressBar progress={item.progress} />
          )}
          {item.error && (
            <span className="truncate text-xs text-accent-danger">{item.error}</span>
          )}
        </div>
        <div className="text-right text-xs uppercase text-fg-muted tabular-nums">
          {item.kind}
        </div>
        <div className="text-right text-xs text-fg-muted tabular-nums">
          {formatBytes(item.size)}
        </div>
        <div className="text-right text-xs text-fg-muted tabular-nums">
          {item.duration_ms > 0 ? formatDuration(item.duration_ms) : "-"}
        </div>
        <div className="flex items-center justify-end">
          <RowStatus tone={tone} item={item} />
        </div>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.15 }}
            className="overflow-hidden border-b border-border/60 bg-bg-elevated/40"
          >
            <RowDetail item={item} />
          </motion.div>
        )}
      </AnimatePresence>
      {/*
        Hidden on screen, visible in the print-to-PDF export. This
        duplicates the collapsed detail panel so every row shows its
        verdict and NCA breakdown in the report, not just the one the
        user happened to expand.
      */}
      {!open && (
        <div
          data-print-expand
          className="hidden border-b border-border/60 bg-bg-elevated/40"
        >
          <RowDetail item={item} />
        </div>
      )}
    </>
  );
}

function RowDetail({ item }: { item: SweepItem }) {
  const verdict = item.result ? buildVerdict(item.result) : null;
  return (
    <div className="flex flex-col gap-3 px-5 py-3 text-sm">
      <div className="text-xs font-mono text-fg-muted break-all">{item.path}</div>
      {verdict && (
        <div>
          <div className="text-xs font-medium text-fg">{verdict.headline}</div>
          <div className="text-xs text-fg-muted leading-relaxed">
            {verdict.summary}
          </div>
          {verdict.bullets.length > 0 && (
            <ul className="mt-1.5 list-disc pl-4 text-xs text-fg-muted">
              {verdict.bullets.map((b, i) => (
                <li key={i}>{b}</li>
              ))}
            </ul>
          )}
        </div>
      )}
      {item.result && item.result.ncas.length > 0 && (
        <div className="flex flex-col gap-1">
          <div className="text-xs font-medium text-fg">NCAs</div>
          {item.result.ncas.map((n, i) => (
            <div key={i} className="flex items-center gap-2 text-xs text-fg-muted">
              <span className="truncate font-mono text-fg">{n.file_name}</span>
              <span className="text-fg-subtle">-</span>
              <span>{n.content_type ?? "?"}</span>
              {n.content_hash_valid !== null && (
                <span className={n.content_hash_valid ? "text-accent-success" : "text-accent-danger"}>
                  body {n.content_hash_valid ? "ok" : "bad"}
                </span>
              )}
              {n.hash_tree_valid !== null && (
                <span className={n.hash_tree_valid ? "text-accent-success" : "text-accent-danger"}>
                  tree {n.hash_tree_valid ? "ok" : "bad"}
                </span>
              )}
            </div>
          ))}
        </div>
      )}
      {item.result && item.result.structural_errors.length > 0 && (
        <div className="text-xs text-accent-danger">
          {item.result.structural_errors.join("; ")}
        </div>
      )}
    </div>
  );
}

function ProgressBar({ progress }: { progress: number }) {
  const pct = Math.min(100, Math.max(0, Math.round(progress * 100)));
  return (
    <div className="mt-1 h-1 w-full overflow-hidden rounded bg-border">
      <div
        className="h-full bg-accent transition-[width] duration-150 ease-smooth"
        style={{ width: `${pct}%` }}
      />
    </div>
  );
}

function RowStatus({ tone, item }: { tone: string; item: SweepItem }) {
  const label = rowLabel(item);
  const tonePalette: Record<string, string> = {
    valid: "bg-accent-success/15 text-accent-success",
    warn: "bg-accent-warning/15 text-accent-warning",
    invalid: "bg-accent-danger/15 text-accent-danger",
    error: "bg-accent-danger/15 text-accent-danger",
    inflight: "bg-bg-hover text-fg-muted",
  };
  return (
    <span
      className={`rounded px-2 py-0.5 text-xs font-medium ${tonePalette[tone] ?? tonePalette.inflight}`}
    >
      {label}
    </span>
  );
}

function toneFor(
  item: SweepItem,
  verdictTone?: string,
): "valid" | "warn" | "invalid" | "error" | "inflight" {
  if (item.status === "error") return "error";
  if (item.status !== "done") return "inflight";
  if (!item.result || !item.result.valid) return "invalid";
  if (verdictTone === "repack" || verdictTone === "partial") return "warn";
  return "valid";
}

function rowLabel(item: SweepItem): string {
  switch (item.status as SweepItemStatus) {
    case "pending":
      return "Queued";
    case "decompressing":
      return "Decomp";
    case "verifying":
      return "Verifying";
    case "skipped":
      return "Skipped";
    case "error":
      return "Error";
    case "done":
      if (!item.result || !item.result.valid) return "Invalid";
      return "Valid";
  }
}

function Chevron({ open }: { open: boolean }) {
  return (
    <svg
      width="10"
      height="10"
      viewBox="0 0 10 10"
      className={[
        "text-fg-subtle transition-transform duration-150",
        open ? "rotate-90" : "rotate-0",
      ].join(" ")}
    >
      <path d="M3 2l4 3-4 3z" fill="currentColor" />
    </svg>
  );
}
