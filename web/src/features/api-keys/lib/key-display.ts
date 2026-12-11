import { toDisplayText } from '@/lib/untrusted-text'

/** A key whose name is empty is still a row a person can point at. */
export function keyDisplayName(name: string | undefined, fallback: string, max = 120): string {
  return toDisplayText(name, max).trim() || fallback
}

/** A last-used time in the future cannot be true (clock skew or bad data): show it as unknown. */
export function plausibleLastUsed(iso: string | undefined | null, now = Date.now()): string | null {
  if (!iso) return null
  const ms = new Date(iso).getTime()
  return Number.isNaN(ms) || ms > now + 5 * 60_000 ? null : iso
}
