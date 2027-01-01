import { describe, expect, it } from 'vitest'

import { oidcTestFailureText, type SignInTestResult } from './test-failure-text'

const t = ((_key: string, english: string, vars?: Record<string, string>) =>
  english.replace(/\{(\w+)\}/g, (_, k: string) => vars?.[k] ?? '')) as Parameters<
  typeof oidcTestFailureText
>[2]

const refused = (detail?: string): SignInTestResult => ({
  test_id: 't',
  status: 'failed',
  reason: 'client_refused',
  detail,
})

describe('a refused client', () => {
  it('says to wait first when the secret was not accepted: a new one takes a moment', () => {
    expect(oidcTestFailureText(refused('secret'), 'Microsoft', t)).toBe(
      'Microsoft did not accept the secret. A new secret can take a minute to work: wait, then test again. If it still fails, check that you copied the Value, not the Secret ID.'
    )
  })

  it('points at both IDs when the app is not found', () => {
    expect(oidcTestFailureText(refused('app'), 'Microsoft', t)).toBe(
      'Microsoft cannot find this app in the directory. Check both IDs.'
    )
  })

  it('keeps the general text without a detail', () => {
    expect(oidcTestFailureText(refused(), 'Microsoft', t)).toContain('client ID or the secret')
  })
})
