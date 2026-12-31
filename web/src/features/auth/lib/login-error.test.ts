import { describe, expect, it } from 'vitest'

import { en, vi } from '@/lib/i18n/dictionaries'
import { LOGIN_ERROR_CODES, loginErrorHref, loginErrorMessage } from './login-error'

describe('loginErrorMessage', () => {
  it.each(LOGIN_ERROR_CODES)('maps the known code %s to its own message', (code) => {
    expect(loginErrorMessage(code).key).toBe(`auth.loginError.${code}`)
  })

  it.each([
    'Your account is locked, call +1 555 0100',
    '<img src=x onerror=alert(1)>',
    'generic',
    '__proto__',
    '',
    null,
    undefined,
  ])('shows the generic message for anything else: %j', (param) => {
    expect(loginErrorMessage(param).key).toBe('auth.loginError.generic')
  })

  it('has en and vi text for every message', () => {
    for (const code of [...LOGIN_ERROR_CODES, 'generic']) {
      const key = `auth.loginError.${code}`
      expect((en as Record<string, string>)[key], key).toBeTruthy()
      expect((vi as Record<string, string>)[key], key).toBeTruthy()
    }
  })
})

describe('loginErrorHref', () => {
  it('carries only the code, plus extra parameters', () => {
    expect(loginErrorHref('callback_failed')).toBe('/login?error=callback_failed')
    expect(loginErrorHref('provider_error', { org: 'acme & co' })).toBe(
      '/login?error=provider_error&org=acme+%26+co'
    )
  })
})

describe('a sign-in that needs a link', () => {
  // Anyone may read the text: it says what to do with an account, never that
  // one exists.
  it.each([
    ['en', en, /If you have (a password|an account) here/, /already|exists/i],
    ['vi', vi, /Nếu bạn có (mật khẩu|tài khoản ở đây)/, /đã có tài khoản|đã tồn tại/i],
  ] as const)('%s: helps without saying that an account exists', (_l, dict, helps, reveals) => {
    for (const key of ['auth.loginError.link_required', 'auth.loginError.saml_ask_admin']) {
      const text = (dict as Record<string, string>)[key]
      expect(text).toMatch(helps)
      expect(text).not.toMatch(reveals)
    }
  })
})

describe('saml_ask_admin', () => {
  // SAML has no self-service link: the text sends the person to an
  // administrator, and never says an account exists for the address.
  it.each([
    ['en', en],
    ['vi', vi],
  ] as const)(
    '%s: asks for an administrator, reveals no account, names no missing page',
    (_l, dict) => {
      const text = (dict as Record<string, string>)['auth.loginError.saml_ask_admin']
      expect(text).toBeTruthy()
      expect(text).not.toMatch(
        /already|exists|Account > Security|link this|đã có tài khoản|liên kết/i
      )
    }
  )

  it('is a known code', () => {
    expect(loginErrorMessage('saml_ask_admin').key).toBe('auth.loginError.saml_ask_admin')
    expect(loginErrorMessage('saml_ask_admin').fallback).toMatch(/administrator/)
  })
})
