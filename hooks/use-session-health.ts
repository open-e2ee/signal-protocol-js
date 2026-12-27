/**
 * useSessionHealth Hook
 *
 * React hook for checking Signal Protocol session health.
 * Provides client-side health checking for encryption sessions.
 *
 * @example
 * ```typescript
 * function EncryptionStatus({ userId }: { userId: string }) {
 *   const signal = useSignalProtocolClient();
 *   const { health, isLoading, error, refresh } = useSessionHealth({ signal, userId });
 *
 *   if (isLoading) return <Text>Checking...</Text>;
 *   if (error) return <Text>Error: {error.message}</Text>;
 *
 *   return (
 *     <Text>Status: {health?.status}</Text>
 *   );
 * }
 * ```
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import type { SessionHealthResult } from '../client/types';
import type { SignalProtocolClient } from '../types/api';

/**
 * Hook result type
 */
export {};
export interface UseSessionHealthResult {
  /** Health check result */
  health: SessionHealthResult | null;
  /** Whether check is in progress */
  isLoading: boolean;
  /** Error if check failed */
  error: Error | null;
  /** Manually trigger a health check */
  refresh: () => Promise<void>;
}

export interface UseSessionHealthOptions {
  /** Signal Protocol client used to run the health check */
  signal: Pick<SignalProtocolClient, 'getSessionHealth'>;
  /** User ID to check session health for (undefined to skip) */
  userId: string | undefined;
}

/**
 * Hook for checking session health with a user
 *
 * @param options - Health-check dependencies and target user
 * @returns Health check result with loading/error states
 */
export function useSessionHealth({
  signal,
  userId,
}: UseSessionHealthOptions): UseSessionHealthResult {
  const [health, setHealth] = useState<SessionHealthResult | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const requestIdRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, []);

  const refresh = useCallback(async () => {
    const requestId = ++requestIdRef.current;

    if (!userId) {
      setError(null);
      setHealth(null);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    setError(null);

    try {
      const result = await signal.getSessionHealth(userId);
      if (!mountedRef.current || requestId !== requestIdRef.current) {
        return;
      }
      setHealth(result);
    } catch (e) {
      if (!mountedRef.current || requestId !== requestIdRef.current) {
        return;
      }
      setError(e as Error);
      setHealth(null);
    } finally {
      if (mountedRef.current && requestId === requestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, [signal, userId]);

  useEffect(() => {
    void refresh();
    return () => {
      requestIdRef.current += 1;
    };
  }, [refresh]);

  return { health, isLoading, error, refresh };
}
