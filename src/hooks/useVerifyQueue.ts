import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { VerifyJob, VerifyResult } from "../types";

export interface EnqueueOptions {
  deep?: boolean;
}

interface ProgressEvent {
  job_id: string;
  progress: number;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(idx + 1) : p;
}

export function useVerifyQueue() {
  const [jobs, setJobs] = useState<VerifyJob[]>([]);
  const runningRef = useRef(false);

  useEffect(() => {
    const unlistenPromise = listen<ProgressEvent>("verify:progress", (evt) => {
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
          const result = await invoke<VerifyResult>("verify_file", {
            path: next.path,
            jobId: id,
            deep: next.deep,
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

  const enqueue = (paths: string[], options: EnqueueOptions = {}) => {
    const now = Date.now();
    const deep = options.deep ?? false;
    const newJobs: VerifyJob[] = paths.map((p, i) => ({
      id: `${now}-${i}-${Math.random().toString(36).slice(2, 8)}`,
      path: p,
      fileName: basename(p),
      size: 0,
      status: "queued",
      progress: 0,
      deep,
      result: null,
      error: null,
      startedAt: null,
      finishedAt: null,
    }));
    setJobs((prev) => [...prev, ...newJobs]);
  };

  const clear = () => setJobs([]);
  const remove = (id: string) =>
    setJobs((prev) => prev.filter((j) => j.id !== id));

  return { jobs, enqueue, clear, remove };
}
