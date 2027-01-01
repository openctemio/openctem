import { describe, expect, it } from 'vitest'

import { en, vi } from '@/lib/i18n/dictionaries'
import { connectionNote } from '../connection-status'

function translator(locale: 'en' | 'vi') {
  const dict: Record<string, string> = locale === 'vi' ? vi : en
  return (key: string, fallback?: string, vars?: Record<string, string | number>) => {
    let s = dict[key] ?? fallback ?? key
    for (const [k, v] of Object.entries(vars ?? {})) s = s.replaceAll(`{${k}}`, String(v))
    return s
  }
}

const NOT_FOUND = {
  status: 'error',
  status_code: 'INTEGRATION_NOT_FOUND',
  status_message:
    'The service did not find what this connection points at. Check the address and project.',
}

describe('connectionNote', () => {
  it('words a failure from its code in the reader language', () => {
    const note = connectionNote(NOT_FOUND, translator('vi'), 'vi')
    expect(note?.tone).toBe('error')
    expect(note?.text).toBe(vi['errors.INTEGRATION_NOT_FOUND'])
    expect(note?.text).not.toMatch(/did not find/)
  })

  it('shows when a member turned it off as a local date, never the raw ISO text', () => {
    for (const row of [
      // Rows written before the code existed.
      { status: 'disabled', status_message: 'Disabled by user at 2026-11-27T08:59:36Z' },
      {
        status: 'disabled',
        status_code: 'INTEGRATION_DISABLED_BY_USER',
        status_message: 'Disabled by user at 2026-11-27T08:59:36Z',
      },
    ]) {
      const note = connectionNote(row, translator('vi'), 'vi')
      expect(note?.tone).toBe('muted')
      expect(note?.text).toMatch(/^Đã tắt lúc /)
      expect(note?.text).not.toMatch(/2026-11-27T|Disabled by user/)
    }
  })

  it('says a disconnected connection keeps its issue links, with a local date', () => {
    const note = connectionNote(
      {
        status: 'disabled',
        status_code: 'INTEGRATION_DISCONNECTED_KEEP_HISTORY',
        status_message: 'Disconnected at 2026-12-20T10:00:00Z; issue links kept as history',
      },
      translator('en'),
      'en'
    )
    expect(note?.tone).toBe('muted')
    expect(note?.text).toMatch(/^Disconnected on .*kept as history\.$/)
    expect(note?.text).not.toMatch(/2026-12-20T/)
  })

  it('says nothing for a healthy connection', () => {
    expect(connectionNote({ status: 'connected' }, translator('en'), 'en')).toBeNull()
  })

  it('never shows an unsafe stored sentence (older rows can hold upstream text)', () => {
    const note = connectionNote(
      { status: 'error', status_message: 'dial tcp 10.0.0.5:443: i/o timeout' },
      translator('en'),
      'en'
    )
    expect(note?.text).toBe(en['errors.INTEGRATION_TEST_FAILED'])
  })

  it('warns, in the reader language, which rights a connected account lacks', () => {
    const row = {
      status: 'connected',
      status_code: 'INTEGRATION_MISSING_RIGHTS',
      status_message: 'create_issues,move_issues',
    }
    const note = connectionNote(row, translator('en'), 'en')
    expect(note?.tone).toBe('warning')
    expect(note?.text).toBe(
      'Connected, but the account cannot create issues, move issues in the default project.'
    )
    const vn = connectionNote(row, translator('vi'), 'vi')
    expect(vn?.tone).toBe('warning')
    expect(vn?.text).not.toMatch(/create_issues|move_issues|Connected/)
  })

  it('says when the rights of a connected account could not be checked', () => {
    const row = { status: 'connected', status_code: 'INTEGRATION_RIGHTS_NOT_CHECKED' }
    expect(connectionNote(row, translator('en'), 'en')).toEqual({
      text: 'The rights in the default project were not checked. Test again.',
      tone: 'warning',
    })
  })

  it('says that Jira did not answer yet, and that a refused token stopped', () => {
    for (const code of [
      'INTEGRATION_UNREACHABLE',
      'INTEGRATION_UPSTREAM_ERROR',
      'INTEGRATION_RATE_LIMITED',
    ]) {
      const row = { status: 'pending', status_code: code }
      expect(connectionNote(row, translator('en'), 'en')).toEqual({
        text: 'Not checked yet, Jira did not answer. Will retry.',
        tone: 'warning',
      })
    }
    const refused = { status: 'error', status_code: 'INTEGRATION_AUTH_FAILED' }
    expect(connectionNote(refused, translator('en'), 'en')?.text).toBe(
      en['errors.INTEGRATION_AUTH_FAILED']
    )
    expect(connectionNote({ status: 'pending' }, translator('en'), 'en')).toBeNull()
  })

  it('says the network stopped a waiting connection, not that Jira was silent', () => {
    const row = { status: 'pending', status_code: 'INTEGRATION_NETWORK_REFUSED' }
    for (const [locale, dict] of [
      ['en', en],
      ['vi', vi],
    ] as const) {
      expect(connectionNote(row, translator(locale), locale)).toEqual({
        text: dict['errors.INTEGRATION_NETWORK_REFUSED'],
        tone: 'warning',
      })
    }
    expect(en['errors.INTEGRATION_NETWORK_REFUSED']).toContain('Your token was not checked.')
  })

  it('ignores an unknown right and shows no warning when none is known', () => {
    const row = {
      status: 'connected',
      status_code: 'INTEGRATION_MISSING_RIGHTS',
      status_message: 'nonsense,<b>x</b>',
    }
    expect(connectionNote(row, translator('en'), 'en')).toBeNull()
  })

  it('names the sign-in methods a mail server offers, in the reader language', () => {
    const row = (offered: string) => ({
      status: 'error',
      status_code: 'INTEGRATION_EMAIL_SIGN_IN_METHOD',
      status_message: `The mail server offers no sign-in with a user name and password.${offered}`,
    })
    const vietnamese = connectionNote(row(' Offered: NTLM, XOAUTH2.'), translator('vi'), 'vi')
    expect(vietnamese?.text).toContain('NTLM, XOAUTH2')
    expect(vietnamese?.text).not.toMatch(/Offered|offers/)
    expect(connectionNote(row(' Offered: XOAUTH2.'), translator('en'), 'en')?.text).toMatch(
      /offers only XOAUTH2 sign-in/
    )
    // Nothing offered, or text that is not a list of method names.
    for (const other of ['', ' Offered: <b>x</b>.', ' Offered: .'])
      expect(connectionNote(row(other), translator('en'), 'en')?.text).toBe(
        en['errors.INTEGRATION_EMAIL_SIGN_IN_METHOD']
      )
  })
})
