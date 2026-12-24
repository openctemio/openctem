/**
 * How long to wait before asking for a triage again, when no WebSocket tells:
 * 2 seconds, then longer, up to 10. While the server says about how long the run
 * still waits, a sixth of that time, 10 seconds to a minute: the time comes in
 * steps of minutes, so asking sooner shows the same.
 */
export function triagePollInterval(asked: number, waitSeconds?: number): number {
  if (waitSeconds) return Math.min(Math.max((waitSeconds * 1000) / 6, 10_000), 60_000)
  return Math.min(2000 * Math.pow(1.5, asked), 10_000)
}
