/**
 * Detects browser / WebStorage / IndexedDB / OPFS quota-exceeded errors.
 */
export function isQuotaExceededError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { name?: unknown }).name === 'QuotaExceededError'
  );
}
