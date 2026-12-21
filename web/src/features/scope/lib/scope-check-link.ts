/** The Scope page with "Is it in scope?" open, filled with these targets (none: empty). */
export function scopeCheckHref(targets: string[] = []): string {
  return `/scope?check=${encodeURIComponent(targets.join(','))}`
}
