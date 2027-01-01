import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { translate, type TranslateVars } from '@/lib/i18n'
import { en } from '@/lib/i18n/dictionaries/en'
import { vi as viDict } from '@/lib/i18n/dictionaries/vi'

let locale: 'en' | 'vi' = 'en'
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    locale,
    t: (key: string, fallback?: string, vars?: TranslateVars) =>
      translate(locale === 'vi' ? viDict : en, key, fallback, vars, locale),
  }),
}))

import { SSOPostureBadges } from '../components/sso-posture-badges'
import type { AdminOrganization } from '../types'

const org = (n: number) =>
  ({
    saml_enabled: false,
    active_identity_providers: n,
    sso_enforced: false,
  }) as unknown as AdminOrganization

afterEach(cleanup)

describe('SSOPostureBadges', () => {
  it.each([
    ['en', 1, '1 OIDC provider'],
    ['en', 2, '2 OIDC providers'],
    ['vi', 1, '1 nhà cung cấp OIDC'],
    ['vi', 2, '2 nhà cung cấp OIDC'],
  ] as const)('counts the OIDC providers in the page language (%s, %d)', (lang, n, want) => {
    locale = lang
    render(<SSOPostureBadges org={org(n)} />)
    expect(screen.getByText(want)).toBeInTheDocument()
  })
})
