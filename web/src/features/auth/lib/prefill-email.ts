/**
 * The address a link names, when it looks like one. It only fills a field;
 * anything else (a crafted link) gives an empty string.
 */
export function prefillEmail(value: string | null | undefined): string {
  const email = (value ?? '').trim()
  return email.length <= 254 && /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(email) ? email : ''
}
