/**
 * UX-018: when only the platform administrator creates organizations, the
 * notice says how to reach that person, if the installation names a contact.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { DEFAULT_BRAND, type Brand } from '@/lib/brand'
import { installationContact } from '../installation-contact'
import { NoOrganizationNotice } from '../no-organization-notice'

const brand = vi.hoisted(() => ({ current: null as Brand | null }))
vi.mock('@/context/brand-provider', () => ({ useBrand: () => brand.current }))

describe('installationContact', () => {
  it('prefers the support page, then a configured e-mail', () => {
    expect(
      installationContact({ supportUrl: 'https://help.example.com', supportEmail: 'a@example.com' })
    ).toEqual({
      href: 'https://help.example.com',
      mail: false,
    })
    expect(installationContact({ supportUrl: '', supportEmail: 'it@example.com' })).toEqual({
      href: 'mailto:it@example.com',
      mail: true,
    })
  })

  it('names nobody when the installation set no contact (the built-in address is not theirs)', () => {
    expect(installationContact(DEFAULT_BRAND)).toBeNull()
  })
})

describe('NoOrganizationNotice', () => {
  it('offers the configured contact', () => {
    brand.current = { ...DEFAULT_BRAND, supportEmail: 'it@example.com' }
    render(<NoOrganizationNotice hasOtherTeams />)
    expect(screen.getByRole('link', { name: /Contact the administrator/ })).toHaveAttribute(
      'href',
      'mailto:it@example.com'
    )
  })

  it('offers no link without a configured contact', () => {
    brand.current = DEFAULT_BRAND
    render(<NoOrganizationNotice hasOtherTeams />)
    expect(screen.queryByRole('link', { name: /Contact the administrator/ })).toBeNull()
  })
})
