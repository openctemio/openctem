/**
 * One display name for a tool wherever its id is shown (the CVE page's "Who
 * found it", an evidence footer, a source list). The ids ("tenable_sc",
 * "osv-scanner") are for machines; people read the name from the shared
 * catalog `toolNames.<id>` (en and vi), and an id that is not in it is
 * spelled out ("my_scanner" -> "My scanner") instead of shown raw.
 *
 * A value that is already a name (a capital, a space, a dot) is returned as
 * it is: the API sometimes sends the display name.
 */
type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** The ids the platform ships, with the English name (vi is in toolNames.json). */
export const KNOWN_TOOLS: Record<string, string> = {
  amass: 'Amass',
  asn: 'ASN lookup',
  betterleaks: 'Betterleaks',
  checkov: 'Checkov',
  codeql: 'CodeQL',
  'dnsx-enum': 'dnsx brute force',
  dnsx: 'dnsx',
  'gcp-dns': 'Google Cloud DNS',
  gitleaks: 'Gitleaks',
  grype: 'Grype',
  httpx: 'httpx',
  katana: 'Katana',
  kics: 'KICS',
  naabu: 'Naabu',
  nmap: 'Nmap',
  nuclei: 'Nuclei',
  opengrep: 'Opengrep',
  'osv-scanner': 'OSV Scanner',
  prtg: 'PRTG Network Monitor',
  rdap: 'RDAP lookup',
  semgrep: 'Semgrep',
  splunk: 'Splunk',
  subfinder: 'Subfinder',
  tenable_sc: 'Tenable Security Center',
  tlsx: 'tlsx',
  trivy: 'Trivy',
  trufflehog: 'TruffleHog',
  vcenter: 'VMware vCenter',
  'version-match': 'Version match',
  zap: 'OWASP ZAP',
}

const ID_SHAPE = /^[a-z0-9][a-z0-9_-]*$/

/** "my_scanner" -> "My scanner". */
function spellOut(id: string): string {
  const words = id.replace(/[_-]+/g, ' ').trim()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

export function toolDisplayLabel(id: string | null | undefined, t: Translate): string {
  if (!id) return ''
  if (!ID_SHAPE.test(id)) return id
  return t(`toolNames.${id}`, KNOWN_TOOLS[id] ?? spellOut(id))
}
