import { describe, expect, it } from 'vitest'

import { buildHandoverMessage } from '../handover-message'
import { parseReply } from '../parse-reply'

const DIR = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const CID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const GOOGLE = '123456789012-abc123def.apps.googleusercontent.com'

const build = (
  locale: 'en' | 'vi',
  provider: 'entra_id' | 'google_workspace',
  org = 'Example Corp'
) =>
  buildHandoverMessage({
    provider,
    org,
    host: 'openctem.example.com',
    address: `https://openctem.example.com/auth/sso/callback/${provider}`,
    locale,
    product: 'OpenCTEM',
  })

describe('buildHandoverMessage', () => {
  it.each([
    ['en', 'entra_id'],
    ['vi', 'entra_id'],
    ['en', 'google_workspace'],
    ['vi', 'google_workspace'],
  ] as const)('%s %s', (locale, provider) => {
    const text = build(locale, provider)
    expect(text).toMatchSnapshot()
    expect(text).toContain(`https://openctem.example.com/auth/sso/callback/${provider}`)
    expect(text).toContain('Example Corp')
    expect(text).not.toMatch(/\{(org|host|address|product)\}/)
    // It asks for no secret: no reply line for one.
    expect(text).not.toMatch(/^(Value|Client secret)\s*:/m)
    if (provider === 'entra_id') {
      for (const claim of ['email', 'auth_time', 'xms_edov']) expect(text).toContain(claim)
    }
  })

  it.each(['en', 'vi'] as const)('%s: the reply lines are read back', (locale) => {
    const reply = build(locale, 'entra_id')
      .replace(/^Directory \(tenant\) ID:$/m, `Directory (tenant) ID: ${DIR}`)
      .replace(/^Application \(client\) ID:$/m, `Application (client) ID: ${CID}`)
      .replace(/^Secret expires \(YYYY-MM-DD\):$/m, 'Secret expires (YYYY-MM-DD): 2027-06-28')
    expect(parseReply(reply, 'entra_id')).toEqual({
      kind: 'fill',
      directoryId: DIR,
      clientId: CID,
      expiresOn: '2027-06-28',
      containsSecret: false,
    })
    const google = build(locale, 'google_workspace').replace(
      /^Client ID:$/m,
      `Client ID: ${GOOGLE}`
    )
    expect(parseReply(google, 'google_workspace')).toEqual({
      kind: 'fill',
      clientId: GOOGLE,
      containsSecret: false,
    })
  })

  it('keeps an organization name with line breaks on one line', () => {
    const text = build('en', 'entra_id', 'Example\r\nCorp\u2028{address}')
    expect(text).toContain('Example Corp {address} wants to sign in')
  })
})
