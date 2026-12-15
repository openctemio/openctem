/**
 * UX-380: a typed asset name is checked for its type, in the form and by the
 * API. These cases mirror server pkg/domain/asset/typed_name_test.go.
 */
import { describe, expect, it } from 'vitest'
import { ApiClientError } from '@/lib/api/error-handler'
import { nameProblemFromError, nameProblemText, typedNameProblem } from '../typed-name'

const CASES: [name: string, type: string, subType: string, want: string | null][] = [
  ['example.com', 'domain', '', null],
  ['Shop.Example.COM.', 'domain', '', null],
  ['https://example.com/login', 'domain', '', null],
  ['example.com:8443', 'domain', '', null],
  ['*.example.com', 'domain', '', null],
  ['_dmarc.example.com', 'subdomain', '', null],
  ['bücher.example', 'domain', '', null],
  ['not a domain !!', 'domain', '', 'not_a_host_name'],
  ['example.com!!', 'domain', '', 'not_a_host_name'],
  ['example', 'domain', '', 'not_a_host_name'],
  ['192.0.2.10', 'domain', '', 'not_a_host_name'],
  ['exa mple.com', 'subdomain', '', 'not_a_host_name'],
  ['-bad.example.com', 'domain', '', 'not_a_host_name'],

  ['192.0.2.10', 'ip_address', '', null],
  ['192.0.2.10/32', 'ip_address', '', null],
  ['2001:DB8::1', 'ip_address', '', null],
  ['[2001:db8::1]:443', 'ip_address', '', null],
  ['999.1.2.3 nonsense', 'ip_address', '', 'not_an_ip_address'],
  ['999.1.2.3', 'ip_address', '', 'not_an_ip_address'],
  ['192.0.2.0/24', 'ip_address', '', 'not_an_ip_address'],
  ['example.com', 'ip_address', '', 'not_an_ip_address'],

  ['https://app.example.com/login', 'application', 'website', null],
  ['app.example.com', 'website', '', null],
  ['http://intranet:8080', 'application', 'website', null],
  ['https://192.0.2.10:8443/x', 'http_service', '', null],
  ['https://[2001:db8::1]/', 'service', 'http', null],
  ['not a url', 'application', 'website', 'not_a_url'],
  ['ftp://files.example.com', 'website', '', 'not_a_url'],
  ['https://app.example.com:99999', 'service', 'http', 'not_a_url'],
  ['https://user:pw@app.example.com', 'discovered_url', '', 'not_a_url'],
  ['https://', 'service', 'discovered_url', 'not_a_url'],

  ['192.0.2.10:443', 'open_port', '', null],
  ['db.example.com:5432/tcp', 'service', 'open_port', null],
  ['[2001:db8::1]:22', 'open_port', '', null],
  ['2001:db8::1:22:tcp', 'open_port', '', null],
  ['192.0.2.10', 'open_port', '', 'not_a_port'],
  ['192.0.2.10:0', 'open_port', '', 'not_a_port'],
  ['192.0.2.10:443/icmp', 'open_port', '', 'not_a_port'],
  ['some port', 'service', 'open_port', 'not_a_port'],

  ['corp-lan', 'network', '', null],
  ['Office / Floor 2', 'network', '', null],
  ['10.0.0.0/8', 'network', 'ip_block', null],
  ['2001:db8::/32', 'subnet', '', null],
  ['10.0.0.0/33', 'network', '', 'not_a_cidr'],
  ['999.1.2.0/24', 'subnet', '', 'not_a_cidr'],

  ["Bob's laptop", 'host', '', null],
  ['Billing portal', 'application', '', null],
  ['Payments API', 'application', 'api', null],
  ['payments gateway', 'service', '', null],
  ['anything at all !!', 'repository', '', null],
  [
    'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/x/1',
    'service',
    'http',
    null,
  ],
  ['', 'domain', '', null],
]

describe('typedNameProblem', () => {
  it.each(CASES)('%s as %s %s', (name, type, subType, want) => {
    expect(typedNameProblem(name, type, subType || undefined)).toBe(want)
  })

  it('has a sentence for every problem', () => {
    const t = (_k: string, fallback?: string) => fallback ?? ''
    expect(nameProblemText(t, 'not_a_host_name')).toBe('Enter a host name such as example.com.')
    expect(nameProblemText(t, 'not_an_ip_address')).toContain('192.0.2.10')
  })
})

describe('nameProblemFromError', () => {
  const refusal = (details: unknown) =>
    new ApiClientError('Validation failed', 'VALIDATION_FAILED', 422, details as never)

  it('reads the reason the API gave for the name field', () => {
    expect(
      nameProblemFromError(
        refusal([{ field: 'name', message: 'must be a host name', reason: 'not_a_host_name' }])
      )
    ).toBe('not_a_host_name')
  })

  it('is null for another field, an unknown reason or another failure', () => {
    expect(nameProblemFromError(refusal([{ field: 'tags', reason: 'not_a_host_name' }]))).toBeNull()
    expect(nameProblemFromError(refusal([{ field: 'name', reason: 'too_long' }]))).toBeNull()
    expect(nameProblemFromError(new Error('boom'))).toBeNull()
  })
})
