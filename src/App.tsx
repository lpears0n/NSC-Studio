import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { DropZone } from "./components/DropZone";
import { VerifyPanel } from "./components/VerifyPanel";
import { ExtractPanel } from "./components/ExtractPanel";
import { ConvertPanel } from "./components/ConvertPanel";
import { ComparePanel } from "./components/ComparePanel";
import { SweepPanel } from "./components/SweepPanel";
import { StatusBar } from "./components/StatusBar";
import { KeysModal } from "./components/KeysModal";
import type { Mode, VerifyJob, ExtractJob, ConvertJob, ConvertOp } from "./types";
import { useVerifyQueue } from "./hooks/useVerifyQueue";
import { useExtractQueue } from "./hooks/useExtractQueue";
import { useConvertQueue } from "./hooks/useConvertQueue";
import { useAnalyze } from "./hooks/useAnalyze";
import { useKeysConfig } from "./hooks/useKeysConfig";
import { useSweep } from "./hooks/useSweep";
import { useCompare } from "./hooks/useCompare";

const SWEEP_EDITION = import.meta.env.VITE_SWEEP_EDITION === "1";
const APP_NAME = SWEEP_EDITION ? "NSC Studio Sweep" : "NSC Studio";

export default function App() {
  const [showKeys, setShowKeys] = useState(false);
  const [mode, setMode] = useState<Mode>(SWEEP_EDITION ? "sweep" : "verify");
  const [deepVerify, setDeepVerify] = useState(false);
  const [version, setVersion] = useState<string>("");
  const keys = useKeysConfig();
  useEffect(() => {
    invoke<string>("get_app_version").then(setVersion).catch(() => {});
  }, []);
  const verify = useVerifyQueue();
  const extract = useExtractQueue();
  const convert = useConvertQueue();
  const analyze = useAnalyze();
  const sweep = useSweep();
  const compare = useCompare();

  useEffect(() => {
    if (keys.loaded && !keys.keysPath) {
      setShowKeys(true);
    }
  }, [keys.loaded, keys.keysPath]);

  const handleFiles = (paths: string[]) => {
    if (mode === "verify") {
      verify.enqueue(paths, { deep: deepVerify });
    } else if (mode === "extract") {
      extract.enqueueWithPrompt(paths);
    }
  };

  const handleConvert = (paths: string[], op: ConvertOp) => {
    convert.enqueueWithPrompt(paths, op);
  };

  const verifyEmpty = verify.jobs.length === 0;
  const extractEmpty = extract.jobs.length === 0;
  const runningCount =
    verify.jobs.filter((j: VerifyJob) => j.status === "running").length +
    extract.jobs.filter((j: ExtractJob) => j.status === "running").length +
    convert.jobs.filter((j: ConvertJob) => j.status === "running").length;
  const totalCount =
    verify.jobs.length + extract.jobs.length + convert.jobs.length;

  return (
    <div className="flex h-full flex-col bg-bg">
      <header className="relative flex h-12 items-center justify-between border-b border-border px-5">
        <div className="flex items-center gap-2.5">
          <Logo />
          <h1 className="text-sm font-semibold tracking-tight">{APP_NAME}</h1>
          <span className="text-xs text-fg-subtle">v{version || "?"}</span>
        </div>
        {!SWEEP_EDITION && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <div className="pointer-events-auto">
              <TabSwitcher mode={mode} onChange={setMode} />
            </div>
          </div>
        )}
        <div className="flex items-center gap-1">
          <button
            className="btn-ghost"
            onClick={async () => {
              try {
                const p = await invoke<string>("get_debug_log_path");
                await invoke("open_in_explorer", { path: p });
              } catch (err) {
                console.error(err);
              }
            }}
            title="Reveal the NSC Studio debug log"
          >
            Log
          </button>
          <button
            className="btn-ghost"
            onClick={() => setShowKeys(true)}
            title="Configure keys.txt"
          >
            <KeyIcon /> Keys
          </button>
        </div>
      </header>

      <main className="flex-1 overflow-auto">
        <div
          className={[
            "mx-auto flex min-h-full flex-col px-6 py-8",
            mode === "sweep"
              ? "max-w-[1120px]"
              : mode === "compare"
                ? "max-w-[920px]"
                : "max-w-[720px]",
          ].join(" ")}
        >
          {mode === "verify" ? (
            verifyEmpty ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-6">
                <DropZone onFiles={handleFiles} />
                <DeepVerifyToggle
                  value={deepVerify}
                  onChange={setDeepVerify}
                />
              </div>
            ) : (
              <VerifyPanel
                jobs={verify.jobs}
                onAddMore={handleFiles}
                onClear={verify.clear}
                onRemove={verify.remove}
                deepVerify={deepVerify}
                onDeepVerifyChange={setDeepVerify}
                analyzeJobs={analyze.jobs}
                analyzeDismissed={analyze.dismissed}
                onAnalyzeStart={analyze.start}
                onAnalyzeDismiss={analyze.dismiss}
                onAnalyzeOpenFolder={analyze.openFolder}
              />
            )
          ) : mode === "extract" ? (
            extractEmpty ? (
              <div className="flex flex-1 items-center justify-center">
                <DropZone
                  onFiles={handleFiles}
                  title="Drop files to extract"
                  subtitle="NSP or XCI. Contents unpacked to a folder you choose."
                />
              </div>
            ) : (
              <ExtractPanel
                jobs={extract.jobs}
                onAddMore={handleFiles}
                onClear={extract.clear}
                onRemove={extract.remove}
              />
            )
          ) : mode === "convert" ? (
            <ConvertPanel
              jobs={convert.jobs}
              onStart={handleConvert}
              onClear={convert.clear}
              onRemove={convert.remove}
            />
          ) : mode === "compare" ? (
            <ComparePanel
              job={compare.job}
              onStart={compare.start}
              onReset={compare.reset}
            />
          ) : (
            <SweepPanel
              snapshot={sweep.snapshot}
              onStart={sweep.start}
              onStop={sweep.stop}
              onExportCsv={sweep.exportCsv}
            />
          )}
        </div>
      </main>

      <StatusBar
        keysLoaded={keys.keysLoaded}
        totalJobs={totalCount}
        running={runningCount}
      />

      {showKeys && (
        <KeysModal
          currentPath={keys.keysPath}
          onClose={() => setShowKeys(false)}
          onSaved={(path) => {
            keys.setKeysPath(path);
            setShowKeys(false);
          }}
        />
      )}
    </div>
  );
}

function TabSwitcher({
  mode,
  onChange,
}: {
  mode: Mode;
  onChange: (m: Mode) => void;
}) {
  return (
    <div className="flex items-center gap-0.5 rounded-md border border-border bg-bg-elevated p-0.5">
      <TabButton active={mode === "verify"} onClick={() => onChange("verify")}>
        Verify
      </TabButton>
      <TabButton active={mode === "extract"} onClick={() => onChange("extract")}>
        Extract
      </TabButton>
      <TabButton active={mode === "convert"} onClick={() => onChange("convert")}>
        Convert
      </TabButton>
      <TabButton active={mode === "compare"} onClick={() => onChange("compare")}>
        Compare
      </TabButton>
      <TabButton active={mode === "sweep"} onClick={() => onChange("sweep")}>
        Sweep
      </TabButton>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      className={[
        "rounded px-3 py-1 text-xs font-medium transition-all duration-150 ease-smooth",
        active
          ? "bg-bg-hover text-fg shadow-card"
          : "text-fg-muted hover:text-fg",
      ].join(" ")}
      onClick={onClick}
    >
      {children}
    </button>
  );
}

function Logo() {
  return (
    <div className="flex h-6 w-6 items-center justify-center rounded border border-border-strong bg-bg-elevated">
      <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
        <path
          d="M2 2h3v8H2V2zm5 0h3v8H7V2z"
          fill="currentColor"
          className="text-fg"
        />
      </svg>
    </div>
  );
}

function DeepVerifyToggle({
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
        "group flex max-w-[460px] items-start gap-3 rounded-lg border px-4 py-3 text-left transition-all duration-150 ease-smooth",
        value
          ? "border-accent/30 bg-accent/[0.06]"
          : "border-border/60 bg-bg-elevated/60 hover:border-border hover:bg-bg-elevated",
      ].join(" ")}
      aria-pressed={value}
    >
      <span
        className={[
          "mt-0.5 flex h-4 w-7 shrink-0 items-center rounded-full p-0.5 transition-colors duration-150",
          value ? "bg-accent" : "bg-border",
        ].join(" ")}
      >
        <span
          className={[
            "h-3 w-3 rounded-full bg-bg shadow-sm transition-transform duration-150",
            value ? "translate-x-3" : "translate-x-0",
          ].join(" ")}
        />
      </span>
      <span className="flex flex-col gap-0.5">
        <span className="text-xs font-semibold tracking-tight text-fg">
          Deep verify
        </span>
        <span className="text-xs leading-relaxed text-fg-muted">
          Parse CNMT, hash every NCA body, verify PFS0/IVFC hash trees, and
          read NACP for title info. Matches NSC_BUILDER's full integrity check.
          Slower but definitive.
        </span>
      </span>
    </button>
  );
}

function KeyIcon() {
  return (
    <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
      <path
        d="M10 2a4 4 0 1 0-3.87 5L5 8.13l-1 1v1.5H2.5v2H5v-1l1-1L7.13 9A4 4 0 0 0 10 2zm0 5.5a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3z"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinejoin="round"
        fill="none"
      />
    </svg>
  );
}
