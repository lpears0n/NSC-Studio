import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

interface KeysStatus {
  path: string | null;
  loaded: boolean;
  key_count: number;
}

export function useKeysConfig() {
  const [keysPath, setKeysPathState] = useState<string | null>(null);
  const [keysLoaded, setKeysLoaded] = useState(false);
  const [loaded, setLoaded] = useState(false);

  const refresh = async () => {
    try {
      const status = await invoke<KeysStatus>("get_keys_status");
      setKeysPathState(status.path);
      setKeysLoaded(status.loaded);
    } catch {
      setKeysPathState(null);
      setKeysLoaded(false);
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    refresh();
  }, []);

  const setKeysPath = async (path: string) => {
    await invoke("set_keys_path", { path });
    await refresh();
  };

  return { keysPath, keysLoaded, loaded, setKeysPath, refresh };
}
