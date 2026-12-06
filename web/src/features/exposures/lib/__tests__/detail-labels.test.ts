import { describe, expect, it } from 'vitest'
import { detailLabel } from '../detail-labels'

describe('detailLabel', () => {
  it('writes DNS record types in capitals', () => {
    expect(detailLabel('has_a')).toBe('Has A record')
    expect(detailLabel('has_mx')).toBe('Has MX record')
    expect(detailLabel('has_aaaa')).toBe('Has AAAA record')
  })
  it('names the certificate transparency keys', () => {
    expect(detailLabel('ct_certificates')).toBe('Certificates in transparency logs')
    expect(detailLabel('ct_first_seen')).toBe('Certificate transparency first seen')
  })
  it('keeps the named labels', () => {
    expect(detailLabel('ip_address')).toBe('IP address')
  })
  it('turns any other key into words, with acronyms kept', () => {
    expect(detailLabel('last_seen_at')).toBe('Last seen at')
    expect(detailLabel('dns_ttl')).toBe('DNS TTL')
  })
})
