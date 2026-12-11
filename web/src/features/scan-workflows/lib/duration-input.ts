/**
 * Reading a duration a person types ("2h", "90m", "1h 30m", "45s", "3600"):
 * the step timeout accepts what it shows. A bare number is seconds. The
 * result is whole seconds, or null when the text is not a duration.
 */

const UNIT_SECONDS: Record<string, number> = {
  d: 86400,
  day: 86400,
  days: 86400,
  ngày: 86400,
  h: 3600,
  hr: 3600,
  hrs: 3600,
  hour: 3600,
  hours: 3600,
  giờ: 3600,
  m: 60,
  min: 60,
  mins: 60,
  minute: 60,
  minutes: 60,
  phút: 60,
  s: 1,
  sec: 1,
  secs: 1,
  second: 1,
  seconds: 1,
  giây: 1,
}

const PART = /^(\d+(?:[.,]\d+)?)\s*([a-zà-ỹ]+)\s*/i

export function parseDurationSeconds(text: string): number | null {
  const raw = text.trim().toLowerCase()
  if (!raw) return null
  if (/^\d+$/.test(raw)) return Number(raw)
  let rest = raw
  let total = 0
  let parts = 0
  while (rest) {
    const m = PART.exec(rest)
    if (!m) return null
    const unit = UNIT_SECONDS[m[2]]
    if (!unit) return null
    total += Number(m[1].replace(',', '.')) * unit
    parts += 1
    rest = rest.slice(m[0].length)
  }
  return parts > 0 && Number.isFinite(total) ? Math.round(total) : null
}
