/**
 * Keep each accepted nonce through the entire symmetric timestamp window.
 * The extra second covers the inclusive boundary of integer Unix timestamps.
 */
export function signedRequestNonceTtlSeconds(windowSeconds: number): number {
  return 2 * windowSeconds + 1;
}
