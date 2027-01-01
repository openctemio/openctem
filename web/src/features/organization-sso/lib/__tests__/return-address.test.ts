import { describe, expect, it, vi } from 'vitest'

import { getSSOAuthorizeUrl, getSSOCallbackUrl } from '@/features/sso/actions/sso-auth-actions'

import { checkReturnAddress } from '../return-address'

const A = 'https://openctem.example.com/auth/sso/callback/entra_id'
const HERE = 'https://openctem.example.com'
const check = (over: Partial<Parameters<typeof checkReturnAddress>[0]> = {}) =>
  checkReturnAddress({ provider: 'entra_id', server: A, web: A, here: HERE, ...over })

vi.mock('next/headers', () => ({
  cookies: async () => ({ get: () => undefined }),
  headers: async () => new Headers(),
}))

describe('checkReturnAddress', () => {
  it('shows the address when the three agree', () => {
    expect(check()).toEqual({ kind: 'ok', address: A })
  })

  it.each([
    ['the server has none', { server: '' }],
    ['a final slash', { web: A.replace('.com/', '.com//') }],
    ['another port', { web: A.replace('.com/', '.com:8443/') }],
  ])('is not set correctly: %s', (_name, over) => {
    expect(check(over)).toEqual({ kind: 'missing' })
  })

  it('refuses http, but not on localhost', () => {
    const http = A.replace('https:', 'http:')
    expect(check({ server: http, web: http })).toEqual({ kind: 'not_https' })
    const local = 'http://localhost:3000/auth/sso/callback/entra_id'
    expect(check({ server: local, web: local, here: 'http://localhost:3000' })).toMatchObject({
      kind: 'ok',
    })
  })

  it.each(['https://10.0.0.5', 'https://[fd00::1]', 'https://openctem'])(
    'Google does not take %s',
    (origin) => {
      const a = `${origin}/auth/sso/callback/google_workspace`
      expect(check({ provider: 'google_workspace', server: a, web: a })).toEqual({
        kind: 'google_host',
      })
    }
  )

  it('says where to continue when the page is opened at another origin', () => {
    expect(check({ here: 'https://ctem.corp.example' })).toEqual({
      kind: 'other_origin',
      address: A,
      here: 'ctem.corp.example',
      origin: HERE,
      host: 'openctem.example.com',
    })
  })
})

describe('the address the web sends', () => {
  it('is the one getSSOAuthorizeUrl puts in the request', async () => {
    const fetchSpy = vi.fn(async (_url: string, _init?: RequestInit) => ({
      ok: false,
      json: async () => ({ message: 'no' }),
    }))
    vi.stubGlobal('fetch', fetchSpy)
    await getSSOAuthorizeUrl('entra_id', 'acme')
    const shown = await getSSOCallbackUrl('entra_id')
    const sent = `${fetchSpy.mock.calls[0]?.[0]} ${fetchSpy.mock.calls[0]?.[1]?.body ?? ''}`
    expect(shown).toMatch(/\/auth\/sso\/callback\/entra_id$/)
    expect(sent).toContain(encodeURIComponent(shown))
    vi.unstubAllGlobals()
  })
})
