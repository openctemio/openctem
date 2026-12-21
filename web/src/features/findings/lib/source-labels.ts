/** How a finding was found, in words: one map for the findings pages and exposures. */

const SOURCE_LABELS: Record<string, string> = {
  sast: 'SAST',
  dast: 'DAST',
  sca: 'SCA',
  secret: 'Secret scan',
  iac: 'IaC scan',
  container: 'Container scan',
  cspm: 'CSPM',
  easm: 'EASM',
  rasp: 'RASP',
  waf: 'WAF',
  siem: 'SIEM',
  va: 'Vulnerability scan',
  manual: 'Manual review',
  pentest: 'Pentest',
  bug_bounty: 'Bug bounty',
  red_team: 'Red team',
  audit: 'Audit',
  incident: 'Incident',
  external: 'External',
  threat_intel: 'Threat intel',
  vendor: 'Vendor assessment',
}

/** Whether `source` is a finding technique this build has words for. */
export function isKnownFindingSource(source: string): boolean {
  return Object.prototype.hasOwnProperty.call(SOURCE_LABELS, source)
}

/** "SCA", "Secret scan", "Pentest"… — how a finding was found. */
export function findingSourceLabel(source: string | undefined): string {
  if (!source) return 'Unknown'
  return SOURCE_LABELS[source] ?? source.charAt(0).toUpperCase() + source.slice(1)
}
