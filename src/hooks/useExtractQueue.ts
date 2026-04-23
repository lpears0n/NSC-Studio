import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type { ExtractJob, ExtractResult } from "../types";

interface ProgressEvent {
  job_id: string;
  progress: number;
}

function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(idx + 1) : p;
}

function stripExt(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx > 0 ? name.slice(0, idx) : name;
}

function parentDir(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return idx >= 0 ? p.slice(0, idx) : p;
}

function joinPath(dir: string, name: string): string {
  const sep = dir.includes("\\") ? "\\" : "/";
  return dir.endsWith(sep) ? `${dir}${name}` : `${dir}${sep}${name}`;
}

export function useExtractQueue() {
  const [jobs, setJobs] = useState<ExtractJob[]>([]);
  const runningRef = useRef(false);

  useEffect(() => {
    const unlistenPromise = listen<ProgressEvent>("extract:progress", (evt) => {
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
          const result = await invoke<ExtractResult>("extract_file", {
            path: next.path,
            outputDir: next.outputDir,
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

  /**
   * Enqueue files for extraction. If `baseDir` is provided, each file gets a
   * sibling subfolder under that directory; otherwise files are extracted to
   * `<parent-of-file>/<filename-without-ext>_extracted/`.
   */
  const enqueue = (paths: string[], baseDir?: string) => {
    const now = Date.now();
    const newJobs: ExtractJob[] = paths.map((p, i) => {
      const name = basename(p);
      const folderName = `${stripExt(name)}_extracted`;
      const outputDir = baseDir
        ? joinPath(baseDir, folderName)
        : joinPath(parentDir(p), folderName);
      return {
        id: `${now}-${i}-${Math.random().toString(36).slice(2, 8)}`,
        path: p,
        fileName: name,
        outputDir,
        status: "queued",
        progress: 0,
        result: null,
        error: null,
        startedAt: null,
        finishedAt: null,
      };
    });
    setJobs((prev) => [...prev, ...newJobs]);
  };

  const enqueueWithPrompt = async (paths: string[]) => {
    const choice = await openDialog({
      directory: true,
      multiple: false,
      title: "Choose output folder for extraction",
    });
    if (typeof choice === "string" && choice.length > 0) {
      enqueue(paths, choice);
    } else {
      enqueue(paths);
    }
  };

  const clear = () => setJobs([]);
  const remove = (id: string) =>
    setJobs((prev) => prev.filter((j) => j.id !== id));

  return { jobs, enqueue, enqueueWithPrompt, clear, remove };
}
