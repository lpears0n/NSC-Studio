import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { CompareJob, CompareResult } from "../types";

interface ProgressEvent {
  job_id: string;
  progress: number;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(idx + 1) : p;
}

export function useCompare() {
  const [job, setJob] = useState<CompareJob | null>(null);
  const jobRef = useRef<CompareJob | null>(null);
  jobRef.current = job;

  useEffect(() => {
    const unlistenPromise = listen<ProgressEvent>("compare:progress", (evt) => {
      const { job_id, progress } = evt.payload;
      setJob((prev) => (prev && prev.id === job_id ? { ...prev, progress } : prev));
    });
    return () => {
      unlistenPromise.then((fn) => fn());
    };
  }, []);

  const start = useCallback(async (leftPath: string, rightPath: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const next: CompareJob = {
      id,
      leftPath,
      rightPath,
      leftName: basename(leftPath),
      rightName: basename(rightPath),
      status: "running",
      progress: 0,
      result: null,
      error: null,
      startedAt: Date.now(),
      finishedAt: null,
    };
    setJob(next);
    try {
      const result = await invoke<CompareResult>("compare_files", {
        leftPath,
        rightPath,
        jobId: id,
      });
      setJob((prev) =>
        prev && prev.id === id
          ? {
              ...prev,
              status: "done",
              progress: 1,
              result,
              finishedAt: Date.now(),
            }
          : prev,
      );
    } catch (err) {
      setJob((prev) =>
        prev && prev.id === id
          ? {
              ...prev,
              status: "error",
              error: String(err),
              finishedAt: Date.now(),
            }
          : prev,
      );
    }
  }, []);

  const reset = useCallback(() => setJob(null), []);

  return { job, start, reset };
}
