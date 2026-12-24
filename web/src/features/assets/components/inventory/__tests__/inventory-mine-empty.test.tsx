/**
 * "Mine" with nothing owned (server/docs/specs/assets-i-own.md, R5): the
 * empty state says how a person becomes an owner and offers to show every
 * asset, in English and Vietnamese. It is the empty state only while Mine is
 * on and the list is settled and empty.
 */
import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import en from '@/lib/i18n/dictionaries/en/assets.json'
import vi_ from '@/lib/i18n/dictionaries/vi/assets.json'

let locale = 'en'
vi.mock('@/context/i18n-provider', async () => {
  const { translate } = await vi.importActual<typeof import('@/lib/i18n')>('@/lib/i18n')
  return {
    useTranslation: () => ({
      locale,
      t: (k: string, fb?: string, vars?: Record<string, string | number>) =>
        translate(
          (locale === 'vi' ? vi_ : en) as Record<string, string>,
          k,
          typeof fb === 'string' ? fb : undefined,
          vars,
          locale
        ),
    }),
  }
})

import { MineEmptyState, showsMineEmpty } from '../inventory-mine-empty'

describe('Mine empty state', () => {
  it('says how a person becomes an owner and offers all assets', () => {
    locale = 'en'
    const onShowAll = vi.fn()
    render(<MineEmptyState onShowAll={onShowAll} />)
    expect(screen.getByText('You own no assets yet')).toBeTruthy()
    expect(
      screen.getByText(
        "An administrator names owners on an asset's page, or by rules on a group."
      )
    ).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Show all assets' }))
    expect(onShowAll).toHaveBeenCalledOnce()
  })

  it('reads in Vietnamese', () => {
    locale = 'vi'
    render(<MineEmptyState onShowAll={vi.fn()} />)
    expect(screen.getByText('Bạn chưa sở hữu tài sản nào')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Hiện mọi tài sản' })).toBeTruthy()
  })

  it('shows only with Mine on and a settled empty list', () => {
    expect(showsMineEmpty({ ownedBy: 'me' }, 0, false)).toBe(true)
    expect(showsMineEmpty({ ownedBy: 'me' }, 0, true)).toBe(false)
    expect(showsMineEmpty({ ownedBy: 'me' }, 2, false)).toBe(false)
    expect(showsMineEmpty({}, 0, false)).toBe(false)
  })
})
