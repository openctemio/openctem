/**
 * Row labels of an exposure's detail grid. The keys come from the finding's
 * data ("has_mx", "ct_certificates"), so a label is either named here or
 * built by `detailLabel`, never the key with its underscores removed.
 */
import { humanizeIdentifier } from '@/lib/humanize-identifier'

/** DNS record types, written in capitals ("MX record", never "Mx"). */
const DNS_RECORD_TYPES = new Set([
  'a',
  'aaaa',
  'cname',
  'mx',
  'ns',
  'txt',
  'soa',
  'caa',
  'srv',
  'ptr',
  'dnskey',
  'ds',
])

/** Words of a data key that are not plain words in this console. */
const KEY_WORDS: Record<string, string> = {
  ct: 'Certificate transparency',
  dns: 'DNS',
  ns: 'name server',
  mx: 'MX',
  ttl: 'TTL',
  tls: 'TLS',
  ssl: 'SSL',
  asn: 'ASN',
  cdn: 'CDN',
  waf: 'WAF',
}

const NAMED: Record<string, string> = {
  credential_type: 'Type',
  source_type: 'Source type',
  source_url: 'Source URL',
  source_name: 'Source',
  database_host: 'Host',
  database_name: 'Database',
  database_port: 'Port',
  database_type: 'Type',
  username: 'Username',
  email: 'Email',
  domain: 'Domain',
  identifier: 'Identifier',
  ip_address: 'IP address',
  file_path: 'File',
  repository: 'Repository',
  commit_hash: 'Commit',
  branch: 'Branch',
  line_number: 'Line',
  breach_name: 'Breach',
  breach_date: 'Date',
  is_verified: 'Verified',
  is_revoked: 'Revoked',
  discovered_at: 'Discovered',
  classification: 'Classification',
  // Look-alike domain checks
  ct_certificates: 'Certificates in transparency logs',
  name_servers: 'Name servers',
  // The date of a domain its registry is releasing
  registry_date: 'Date the registry shows',
}

/** "has_mx" -> "Has MX record"; "ct_logged_at" -> "Certificate transparency logged at". */
export function detailLabel(key: string): string {
  const named = NAMED[key]
  if (named) return named
  const record = /^has_([a-z]+)$/.exec(key)
  if (record && DNS_RECORD_TYPES.has(record[1])) {
    return `Has ${record[1].toUpperCase()} record`
  }
  const words = key
    .split(/[._\-\s]+/)
    .filter(Boolean)
    .map((w) => {
      const lower = w.toLowerCase()
      return DNS_RECORD_TYPES.has(lower) && lower !== 'a' && lower !== 'ds'
        ? lower.toUpperCase()
        : (KEY_WORDS[lower] ?? humanizeIdentifier(w).toLowerCase())
    })
  const text = words.join(' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}
