import { useCallback, useEffect, useRef, useState } from 'react';

export type CopyState = 'idle' | 'copied' | 'failed';

export function useCopyToClipboard(resetDelayMs = 1800) {
  const [status, setStatus] = useState<CopyState>('idle');
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const copy = useCallback(
    async (text: string): Promise<boolean> => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
          setStatus('failed');
          return false;
        }
        await navigator.clipboard.writeText(text);
        setStatus('copied');
        timerRef.current = window.setTimeout(() => setStatus('idle'), resetDelayMs);
        return true;
      } catch {
        setStatus('failed');
        timerRef.current = window.setTimeout(() => setStatus('idle'), resetDelayMs);
        return false;
      }
    },
    [resetDelayMs],
  );

  return { status, copy };
}
