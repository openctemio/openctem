import { describe, expect, it } from 'vitest'

import { translate } from '@/lib/i18n'
import { en, vi, type Dictionary } from '@/lib/i18n/dictionaries'
import type { SSOChange } from '../api/use-sso-changes'
import { changeSummary } from '../lib/change-summary'

const dictionaries: Record<string, Dictionary> = { en, vi }
const say = (locale: string, change: Partial<SSOChange>) =>
  changeSummary(
    (key, fallback, vars) => translate(dictionaries[locale], key, fallback, vars, locale),
    locale,
    { summary: 'the server text', payload: {}, ...change } as SSOChange
  )

const saml = {
  idp_entity_id: 'https://idp.example.com',
  idp_sso_url: 'https://idp.example.com/sso',
  auto_provision: true,
  enabled: true,
}
const sha = '0123456789abcdef0123456789abcdef'

const cases: [string, Partial<SSOChange>, string, string][] = [
  [
    'a secret of a named provider',
    {
      kind: 'idp_update',
      payload: {
        client_secret_changed: true,
        target_provider: 'entra_id',
        target_name: 'Example Corp sign-in',
      },
    },
    'Change the Microsoft Entra ID identity provider "Example Corp sign-in" (client secret)',
    'Thay đổi nhà cung cấp danh tính Microsoft Entra ID "Example Corp sign-in" (client secret)',
  ],
  [
    'several fields, no name recorded',
    {
      kind: 'idp_update',
      payload: { client_secret_changed: false, display_name: 'Corp', is_active: false },
    },
    'Change an identity provider (display name, active)',
    'Thay đổi một nhà cung cấp danh tính (tên hiển thị, kích hoạt)',
  ],
  [
    'a new provider',
    {
      kind: 'idp_create',
      payload: {
        provider: 'google_workspace',
        display_name: 'Google',
        client_id: 'cid-1',
        auto_provision: false,
      },
    },
    'Add the Google Workspace identity provider "Google" (client ID "cid-1", auto-provision off)',
    'Thêm nhà cung cấp danh tính Google Workspace "Google" (client ID "cid-1", tự động cấp tài khoản tắt)',
  ],
  [
    'SAML turned on',
    { kind: 'saml_config', payload: saml, certificate_sha256: sha },
    'Set the SAML configuration (IdP entity "https://idp.example.com", sign-in URL "https://idp.example.com/sso", signing certificate SHA-256 0123456789abcdef..., auto-provision on, enabled on)',
    'Đặt cấu hình SAML (IdP entity "https://idp.example.com", URL đăng nhập "https://idp.example.com/sso", chứng chỉ ký SHA-256 0123456789abcdef..., tự động cấp tài khoản bật, kích hoạt bật)',
  ],
  [
    'SAML that is off and stays off',
    { kind: 'saml_config', payload: { ...saml, enabled: false, enabled_unchanged: true } },
    'Set the SAML configuration (IdP entity "https://idp.example.com", sign-in URL "https://idp.example.com/sso", signing certificate SHA-256 (none), auto-provision on; the connection is off and stays off)',
    'Đặt cấu hình SAML (IdP entity "https://idp.example.com", URL đăng nhập "https://idp.example.com/sso", chứng chỉ ký SHA-256 (không có), tự động cấp tài khoản bật; kết nối đang tắt và vẫn tắt)',
  ],
  [
    'new people on a domain',
    {
      kind: 'domain_jit',
      payload: { domain: 'example.com', jit_enabled: true, jit_role: '' },
    },
    "Let the organization's SSO admit new people on example.com as the identity provider's default role",
    'Cho phép SSO của tổ chức nhận người mới trên example.com với vai trò mặc định của nhà cung cấp danh tính',
  ],
]

describe('what a waiting sign-in change does', () => {
  it.each(cases)('%s, in both languages', (_name, change, english, vietnamese) => {
    expect(say('en', change)).toBe(english)
    expect(say('vi', change)).toBe(vietnamese)
  })

  it.each<[string, Partial<SSOChange>]>([
    ['kind', { kind: 'something_new' as SSOChange['kind'] }],
    [
      'provider',
      {
        kind: 'idp_create',
        payload: { provider: 'new_one', client_id: 'c', auto_provision: true },
      },
    ],
    // An owner must not approve a sentence that leaves a field out.
    ['field', { kind: 'idp_update', payload: { client_secret_changed: true, new_field: 'x' } }],
    ['payload', { kind: 'saml_config' }],
  ])('uses the server text for a %s it does not know', (_name, change) => {
    expect(say('vi', change)).toBe('the server text')
  })

  it('shows a name as text, whatever is in it', () => {
    const name = '{lines} <b>x</b>'
    expect(
      say('en', {
        kind: 'idp_update',
        payload: { client_secret_changed: true, target_provider: 'okta', target_name: name },
      })
    ).toBe(`Change the Okta identity provider "${name}" (client secret)`)
  })
})
