import { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { open } from "@tauri-apps/plugin-dialog";

interface Props {
  currentPath: string | null;
  onClose: () => void;
  onSaved: (path: string) => void;
}

export function KeysModal({ currentPath, onClose, onSaved }: Props) {
  const [path, setPath] = useState(currentPath ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const browse = async () => {
    const selection = await open({
      multiple: false,
      filters: [
        { name: "Keys", extensions: ["txt", "keys", "dat"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (typeof selection === "string") setPath(selection);
  };

  const save = async () => {
    setError(null);
    setSaving(true);
    try {
      await onSaved(path);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <AnimatePresence>
      <motion.div
        className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.12 }}
        onClick={onClose}
      >
        <motion.div
          className="card w-[440px] bg-bg-elevated p-5"
          initial={{ opacity: 0, scale: 0.96, y: 4 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.98 }}
          transition={{ duration: 0.15, ease: [0.22, 1, 0.36, 1] }}
          onClick={(e) => e.stopPropagation()}
        >
          <h3 className="text-base font-medium tracking-tight">
            Keys configuration
          </h3>
          <p className="mt-1 text-xs text-fg-muted">
            Point to your <code className="font-mono">keys.txt</code> (Lockpick
            or equivalent).
          </p>
          <div className="mt-4 flex gap-2">
            <input
              type="text"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              placeholder="C:\switch\prod.keys"
              spellCheck={false}
              className="flex-1 rounded-md border border-border bg-bg px-3 py-2 font-mono text-xs outline-hidden transition-colors focus:border-fg/30"
            />
            <button className="btn-ghost border border-border" onClick={browse}>
              Browse
            </button>
          </div>
          {error && (
            <div className="mt-3 text-xs text-accent-danger">{error}</div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-ghost" onClick={onClose}>
              Cancel
            </button>
            <button
              className="btn-primary"
              onClick={save}
              disabled={!path || saving}
            >
              {saving ? "Saving..." : "Save"}
            </button>
          </div>
        </motion.div>
      </motion.div>
    </AnimatePresence>
  );
}
