/** Lower case, letters and digits only, one space between words. */
function normalize(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim()
}

/**
 * Whether a finding's description says anything its title does not. Scanners
 * often template the description around the title ("A <title> was detected in
 * the source code ..."), so showing it under the title only repeats the title.
 * False when the description is empty, equals the title, or contains the
 * whole title, ignoring case, punctuation and spacing.
 */
export function descriptionAddsInfo(
  title: string | null | undefined,
  description: string | null | undefined
): boolean {
  const d = normalize(description ?? '')
  if (!d) return false
  const t = normalize(title ?? '')
  if (!t) return true
  return !d.includes(t)
}
