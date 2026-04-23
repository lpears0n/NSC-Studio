import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import { motion } from "framer-motion";

interface Props {
  onFiles: (paths: string[]) => void;
  compact?: boolean;
  title?: string;
  subtitle?: string;
}

export function DropZone({
  onFiles,
  compact = false,
  title = "Drop files to verify",
  subtitle = "NSP, XCI, or NCA. Multiple files supported.",
}: Props) {
  const [hovering, setHovering] = useState(false);

  useEffect(() => {
    const unlistenEnter = listen("tauri://drag-enter", () => setHovering(true));
    const unlistenLeave = listen("tauri://drag-leave", () => setHovering(false));
    const unlistenDrop = listen<{ paths: string[] }>(
      "tauri://drag-drop",
      (evt) => {
        setHovering(false);
        if (evt.payload?.paths?.length) {
          onFiles(evt.payload.paths);
        }
      },
    );
    return () => {
      unlistenEnter.then((fn) => fn());
      unlistenLeave.then((fn) => fn());
      unlistenDrop.then((fn) => fn());
    };
  }, [onFiles]);

  const handleBrowse = async () => {
    const selection = await open({
      multiple: true,
      filters: [
        {
          name: "Switch files",
          extensions: ["nsp", "xci", "nca", "nsz", "nsx"],
        },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (!selection) return;
    const paths = Array.isArray(selection) ? selection : [selection];
    if (paths.length > 0) onFiles(paths as string[]);
  };

  if (compact) {
    return (
      <motion.div
        initial={{ opacity: 0, y: -4 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.15, ease: [0.22, 1, 0.36, 1] }}
        className={[
          "card flex items-center justify-between gap-3 px-4 py-3 transition-colors",
          hovering ? "border-fg/30 bg-bg-hover" : "",
        ].join(" ")}
      >
        <div className="text-xs text-fg-muted">
          Drop more files anywhere, or
        </div>
        <button className="btn-ghost" onClick={handleBrowse}>
          Browse...
        </button>
      </motion.div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
      className="w-full"
    >
      <div
        className={[
          "card flex flex-col items-center justify-center gap-4 px-8 py-16 text-center transition-all duration-150 ease-smooth",
          hovering
            ? "border-fg/40 bg-bg-hover"
            : "border-dashed border-border-strong",
        ].join(" ")}
        style={{ borderStyle: hovering ? "solid" : "dashed" }}
      >
        <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border-strong bg-bg-elevated">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
            <path
              d="M10 3v10m0 0l-4-4m4 4l4-4M4 15v2h12v-2"
              stroke="currentColor"
              strokeWidth="1.4"
              strokeLinecap="round"
              strokeLinejoin="round"
              className="text-fg-muted"
            />
          </svg>
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-medium tracking-tight text-fg">
            {title}
          </h2>
          <p className="text-sm text-fg-muted">{subtitle}</p>
        </div>
        <button className="btn-primary mt-2" onClick={handleBrowse}>
          Browse files
        </button>
      </div>
    </motion.div>
  );
}
