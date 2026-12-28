import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/mcp.json'
import vi from '@/lib/i18n/dictionaries/vi/mcp.json'

import {
  computerAddresses,
  firstBadAddress,
  MAX_RETURN_ADDRESSES,
  returnAddressProblem,
} from '../lib/return-address'

const server = path.resolve(process.cwd(), '../server/pkg/domain/mcpoauth')
const read = (f: string) => readFileSync(path.join(server, f), 'utf8')
// The same table the server's ValidateRedirectURI runs.
const cases = JSON.parse(read('testdata/return_addresses.json')) as {
  accepted: string[]
  refused: string[]
}

describe('return addresses, as the server takes them', () => {
  it.each(cases.accepted)('takes %s', (a) => expect(returnAddressProblem(a)).toBeNull())
  it.each(cases.refused)('refuses "%s"', (a) => expect(returnAddressProblem(a)).not.toBeNull())
  it('refuses one that is too long', () => {
    expect(returnAddressProblem(`https://app.example/${'a'.repeat(2048)}`)).toBe('format')
  })

  it('names what is wrong', () => {
    expect(returnAddressProblem('http://192.0.2.10/callback')).toBe('http')
    expect(returnAddressProblem('https://app.example/cb#x')).toBe('extra')
    expect(returnAddressProblem('myapp://cb')).toBe('scheme')
    expect(returnAddressProblem('app.example/cb')).toBe('format')
    expect(firstBadAddress(['https://a.example/cb', 'http://b.example/cb'])).toEqual({
      address: 'http://b.example/cb',
      problem: 'http',
    })
  })

  it('fills in both spellings of this computer, both taken by the server', () => {
    const both = computerAddresses(33418)
    expect(both).toEqual(['http://127.0.0.1:33418/callback', 'http://localhost:33418/callback'])
    expect(firstBadAddress(both)).toBeNull()
  })
})

describe('the numbers in the steps are those of the server', () => {
  const model = read('model.go')
  const constant = (name: string) => new RegExp(`\\b${name}\\s*=\\s*(.+)`).exec(model)?.[1].trim()
  it.each([
    ['CodeTTL', '60 * time.Second', 'mcp.own.pasteHow', '1 minute', '1 phút'],
    ['CodeTTL', '60 * time.Second', 'mcp.trouble.grantFix', '1 minute', '1 phút'],
    ['RequestTTL', '10 * time.Minute', 'mcp.trouble.expiredFix', '10 minutes', '10 phút'],
    ['RequestTTL', '10 * time.Minute', 'mcp.own.codeHow', '10 minutes', '10 phút'],
    ['FullDataGrantMaxTTL', '7 * 24 * time.Hour', 'mcp.own.dataFull', '7 days', '7 ngày'],
    ['FullDataGrantMaxTTL', '7 * 24 * time.Hour', 'mcp.reach.browserHint', '7 days', '7 ngày'],
    ['FullDataRefreshIdleTTL', '24 * time.Hour', 'mcp.own.dataFull', '24 hours', '24 giờ'],
  ])('%s in %s', (name, value, key, enText, viText) => {
    expect(constant(name)).toBe(value)
    expect(en[key as keyof typeof en]).toContain(enText)
    expect(vi[key as keyof typeof vi]).toContain(viText)
  })

  it('keeps the most addresses of one application', () => {
    const registration = readFileSync(
      path.join(server, '../../../internal/app/mcpoauth/registration.go'),
      'utf8'
    )
    const cimd = readFileSync(path.join(server, '../../../internal/app/mcpoauth/cimd.go'), 'utf8')
    const max = /[mM]axRedirectURIs\s*=\s*(\d+)/.exec(registration + cimd)?.[1]
    expect(Number(max)).toBe(MAX_RETURN_ADDRESSES)
  })
})
