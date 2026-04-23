interface Props {
  keysLoaded: boolean;
  totalJobs: number;
  running: number;
}

export function StatusBar({ keysLoaded, totalJobs, running }: Props) {
  return (
    <footer className="flex h-7 items-center justify-between border-t border-border bg-bg-elevated px-4 text-xs text-fg-muted">
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-1.5">
          <span
            className={[
              "h-1.5 w-1.5 rounded-full",
              keysLoaded ? "bg-accent-success" : "bg-accent-warning",
            ].join(" ")}
          />
          <span>{keysLoaded ? "Keys loaded" : "Keys not configured"}</span>
        </div>
      </div>
      <div className="flex items-center gap-3 font-mono">
        {running > 0 && <span>{running} running</span>}
        {totalJobs > 0 && <span>{totalJobs} total</span>}
      </div>
    </footer>
  );
}
