import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { SweepItem, SweepSnapshot } from "../types";

/**
 * Sweep mode driver. Owns one session snapshot, kept in sync with the
 * backend via two streams:
 *   sweep:update  session-level changes (status, timer, items list)
 *   sweep:item    per-file transitions (started, progress, done, error)
 */
export function useSweep() {
  const [snapshot, setSnapshot] = useState<SweepSnapshot | null>(null);

  useEffect(() => {
    const unlistenUpdate = listen<SweepSnapshot>("sweep:update", (evt) => {
      setSnapshot(evt.payload);
    });
    const unlistenItem = listen<SweepItem>("sweep:item", (evt) => {
      const next = evt.payload;
      setSnapshot((prev) => {
        if (!prev) return prev;
        const items = prev.items.slice();
        const idx = items.findIndex((i) => i.id === next.id);
        if (idx >= 0) items[idx] = next;
        else items.push(next);
        return { ...prev, items };
      });
    });
    // Reconnect to an already-running session if the user refreshes.
    invoke<SweepSnapshot | null>("sweep_status")
      .then((snap) => {
        if (snap) setSnapshot(snap);
      })
      .catch(() => {});
    return () => {
      unlistenUpdate.then((fn) => fn());
      unlistenItem.then((fn) => fn());
    };
  }, []);

  const start = useCallback(
    async (folder: string, settleMs: number, deep: boolean) => {
      const snap = await invoke<SweepSnapshot>("sweep_start", {
        folder,
        settleMs,
        deep,
      });
      setSnapshot(snap);
    },
    [],
  );

  const stop = useCallback(async () => {
    await invoke("sweep_stop");
    setSnapshot(null);
  }, []);

  const exportCsv = useCallback(async (outputPath: string) => {
    return invoke<string>("sweep_export_csv", { outputPath });
  }, []);

  return { snapshot, start, stop, exportCsv };
}
