import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { AnalysisReport, AnalyzeJob } from "../types";

interface ProgressEvent {
  job_id: string;
  progress: number;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(idx + 1) : p;
}

/**
 * Forensic-analysis driver. Unlike verify/extract, analyses are triggered
 * per-file from the verify panel, so we key jobs by the verify job id
 * (or path) the caller hands us.
 */
export function useAnalyze() {
  const [jobs, setJobs] = useState<Record<string, AnalyzeJob>>({});
  const [dismissed, setDismissed] = useState<Set<string>>(new Set());
  const inflight = useRef<Set<string>>(new Set());

  useEffect(() => {
    const p = listen<ProgressEvent>("analyze:progress", (evt) => {
      const { job_id, progress } = evt.payload;
      setJobs((prev) => {
        if (!prev[job_id]) return prev;
        return {
          ...prev,
          [job_id]: { ...prev[job_id], progress },
        };
      });
    });
    return () => {
      p.then((fn) => fn());
    };
  }, []);

  const start = useCallback(async (jobId: string, filePath: string) => {
    if (inflight.current.has(jobId)) return;
    inflight.current.add(jobId);
    setDismissed((prev) => {
      if (!prev.has(jobId)) return prev;
      const next = new Set(prev);
      next.delete(jobId);
      return next;
    });

    const now = Date.now();
    setJobs((prev) => ({
      ...prev,
      [jobId]: {
        id: jobId,
        path: filePath,
        fileName: basename(filePath),
        status: "running",
        progress: 0,
        report: null,
        error: null,
        startedAt: now,
        finishedAt: null,
      },
    }));

    try {
      const report = await invoke<AnalysisReport>("analyze_file", {
        path: filePath,
        jobId,
      });
      setJobs((prev) => ({
        ...prev,
        [jobId]: {
          ...prev[jobId],
          status: "done",
          progress: 1,
          report,
          finishedAt: Date.now(),
        },
      }));
    } catch (err) {
      setJobs((prev) => ({
        ...prev,
        [jobId]: {
          ...prev[jobId],
          status: "error",
          error: String(err),
          finishedAt: Date.now(),
        },
      }));
    } finally {
      inflight.current.delete(jobId);
    }
  }, []);

  const dismiss = useCallback((jobId: string) => {
    setJobs((prev) => {
      if (!prev[jobId]) return prev;
      const { [jobId]: _removed, ...rest } = prev;
      return rest;
    });
    setDismissed((prev) => {
      if (prev.has(jobId)) return prev;
      const next = new Set(prev);
      next.add(jobId);
      return next;
    });
  }, []);

  const openFolder = useCallback(async (path: string) => {
    try {
      await invoke("open_in_explorer", { path });
    } catch (err) {
      console.error("open_in_explorer failed", err);
    }
  }, []);

  return { jobs, dismissed, start, dismiss, openFolder };
}
