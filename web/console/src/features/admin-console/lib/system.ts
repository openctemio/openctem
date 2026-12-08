import type { PillTone } from '@/features/shared/components/tone-pill'

/** Tone of a check level: 0 ok, 1 warning, 2 critical. */
export function levelTone(level: number): PillTone {
  if (level >= 2) return 'destructive'
  if (level === 1) return 'warning'
  return 'success'
}

export type LevelKey = 'ok' | 'warning' | 'critical'

export function levelKey(level: number): LevelKey {
  if (level >= 2) return 'critical'
  if (level === 1) return 'warning'
  return 'ok'
}

/** Sizes are written by the shared formatter ("512 B", "8 GB"). */
export { formatBytes } from '@/lib/format-metric'

/** Whole days until a certificate expires (negative once expired). */
export function daysLeft(seconds: number | undefined): number | null {
  return seconds === undefined ? null : Math.floor(seconds / 86400)
}

/** Backup age as hours, for the 26 hour rule. */
export function hoursAgo(seconds: number | undefined): number | null {
  return seconds === undefined ? null : Math.floor(seconds / 3600)
}
