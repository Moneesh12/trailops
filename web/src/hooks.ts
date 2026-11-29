import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "./api";

export interface LoadState<T> {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

/** Run an async loader on mount and whenever ``key`` changes. Keeps old data while reloading. */
export function useLoad<T>(loader: () => Promise<T>, key: string): LoadState<T> {
  const [state, setState] = useState<{ data?: T; error: string | null; loadedKey: string | null }>({
    error: null,
    loadedKey: null,
  });
  const [tick, setTick] = useState(0);
  const loaderRef = useRef(loader);
  useEffect(() => {
    loaderRef.current = loader;
  });

  useEffect(() => {
    let cancelled = false;
    loaderRef
      .current()
      .then((data) => {
        if (!cancelled) setState({ data, error: null, loadedKey: `${key}#${tick}` });
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          const message = err instanceof ApiError ? err.message : "Something went wrong";
          setState((prev) => ({ ...prev, error: message, loadedKey: `${key}#${tick}` }));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [key, tick]);

  const reload = useCallback(() => setTick((n) => n + 1), []);
  return {
    data: state.data,
    error: state.error,
    loading: state.loadedKey !== `${key}#${tick}`,
    reload,
  };
}

/** Message text from any thrown value. */
export function errorMessage(err: unknown): string {
  return err instanceof ApiError || err instanceof Error ? err.message : "Something went wrong";
}
