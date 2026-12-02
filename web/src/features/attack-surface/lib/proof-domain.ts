/**
 * What a person types as a domain to prove, read the way they mean it: a
 * pasted address ("https://www.example.com/login") gives its host name, a
 * wildcard ("*.example.com") its root, case and a trailing dot are dropped.
 * The server is the authority (it normalizes again and refuses public
 * suffixes and shared consumer domains); this only catches what is plainly
 * not a domain before a request is sent, and tells whether a search text is
 * worth offering "Prove <text>" for.
 */

/** The host name in `text`, or null when it is not a DNS name. */
export function proofDomainOf(text: string): string | null {
  let v = text.trim().toLowerCase()
  if (!v || /\s/.test(v)) return null
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
  v = v.split(/[/?#]/, 1)[0] ?? ''
  if (v.includes('@')) return null
  v = v.replace(/:\d+$/, '').replace(/\.$/, '')
  if (v.startsWith('*.')) v = v.slice(2)
  if (!v || v.length > 253 || !v.includes('.')) return null
  // An address is not a domain.
  if (/^[\d.]+$/.test(v) || v.includes(':')) return null
  const labels = v.split('.')
  const ok = labels.every(
    (l) => l.length >= 1 && l.length <= 63 && /^[\p{L}\p{N}-]+$/u.test(l) && !/^-|-$/.test(l)
  )
  if (!ok) return null
  // The last label is a top-level name: letters, or a punycode label.
  const tld = labels[labels.length - 1]
  if (!/^(\p{L}{2,63}|xn--[a-z0-9-]+)$/u.test(tld)) return null
  return v
}
