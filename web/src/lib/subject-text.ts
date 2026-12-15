/**
 * A page or section name placed inside a sentence ("Couldn't load {title}",
 * "You do not have access to {title}"): "Programs" reads "couldn't load
 * programs", not "Couldn't load Programs". The one place that decides it, so
 * every error and access notice builds its title the same way.
 *
 * Only a plain capitalised word is lowered. Acronyms ("SLA compliance"),
 * names with a capital inside ("GitHub") and the product names below keep
 * their capital, and text that already starts in lower case is unchanged.
 */
const PRODUCT_NAMES = new Set([
  'Amazon',
  'Asana',
  'Azure',
  'Defender',
  'Docker',
  'Elastic',
  'Entra',
  'Google',
  'Jira',
  'Kubernetes',
  'Linear',
  'Microsoft',
  'Nessus',
  'Okta',
  'Qualys',
  'Slack',
  'Splunk',
  'Telegram',
  'Tenable',
])

export function subjectText(title: string, locale?: string): string {
  // Lowering the first letter is an English habit. In another language the
  // lowered word can read as a different one (Vietnamese "xem chung" for the
  // General page), so the name stays as the page shows it.
  if (locale && !locale.toLowerCase().startsWith('en')) return title
  const first = title.split(/\s+/, 1)[0] ?? ''
  if (!/^[A-Z][a-z]+[,:;.]?$/.test(first)) return title
  if (PRODUCT_NAMES.has(first.replace(/[,:;.]$/, ''))) return title
  return title.charAt(0).toLowerCase() + title.slice(1)
}
