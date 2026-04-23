import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type { ConvertJob, ConvertOp, ConvertResult } from "../types";

interface ProgressEvent {
  job_id: string;
  progress: number;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(idx + 1) : p;
}
function parentDir(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(0, idx) : p;
}

export function useConvertQueue() {
  const [jobs, setJobs] = useState<ConvertJob[]>([]);
  const runningRef = useRef(false);

  useEffect(() => {
    const unlistenPromise = listen<ProgressEvent>("convert:progress", (evt) => {
      const { job_id, progress } = evt.payload;
      setJobs((prev) =>
        prev.map((j) => (j.id === job_id ? { ...j, progress } : j)),
      );
    });
    return () => {
      unlistenPromise.then((fn) => fn());
    };
  }, []);

  const processNext = useCallback(async () => {
    if (runningRef.current) return;
    setJobs((current) => {
      const next = current.find((j) => j.status === "queued");
      if (!next) return current;
      runningRef.current = true;
      (async () => {
        const id = next.id;
        setJobs((prev) =>
          prev.map((j) =>
            j.id === id
              ? { ...j, status: "running", startedAt: Date.now() }
              : j,
          ),
        );
        try {
          const result = await invoke<ConvertResult>("convert_file", {
            path: next.path,
            outputDir: next.outputDir,
            op: next.op,
            jobId: id,
          });
          setJobs((prev) =>
            prev.map((j) =>
              j.id === id
                ? {
                    ...j,
                    status: "done",
                    result,
                    progress: 1,
                    finishedAt: Date.now(),
                  }
                : j,
            ),
          );
        } catch (err) {
          setJobs((prev) =>
            prev.map((j) =>
              j.id === id
                ? {
                    ...j,
                    status: "error",
                    error: String(err),
                    finishedAt: Date.now(),
                  }
                : j,
            ),
          );
        } finally {
          runningRef.current = false;
          processNext();
        }
      })();
      return current;
    });
  }, []);

  useEffect(() => {
    processNext();
  }, [jobs, processNext]);

  const enqueue = (paths: string[], op: ConvertOp, outputDir?: string) => {
    const now = Date.now();
    const newJobs: ConvertJob[] = paths.map((p, i) => ({
      id: `${now}-${i}-${Math.random().toString(36).slice(2, 8)}`,
      op,
      path: p,
      fileName: basename(p),
      outputDir: outputDir ?? parentDir(p),
      status: "queued",
      progress: 0,
      result: null,
      error: null,
      startedAt: null,
      finishedAt: null,
    }));
    setJobs((prev) => [...prev, ...newJobs]);
  };

  const enqueueWithPrompt = async (paths: string[], op: ConvertOp) => {
    // auto_rename rewrites in place, no destination needed.
    if (op === "auto_rename") {
      enqueue(paths, op);
      return;
    }
    const choice = await openDialog({
      directory: true,
      multiple: false,
      title: "Choose output folder",
    });
    if (typeof choice === "string" && choice.length > 0) {
      enqueue(paths, op, choice);
    } else {
      enqueue(paths, op);
    }
  };

  const clear = () => setJobs([]);
  const remove = (id: string) =>
    setJobs((prev) => prev.filter((j) => j.id !== id));

  return { jobs, enqueue, enqueueWithPrompt, clear, remove };
}
