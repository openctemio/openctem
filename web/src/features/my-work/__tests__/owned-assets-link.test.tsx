/**
 * "Assets I own" on My Work (server/docs/specs/assets-i-own.md, R6, R10,
 * R11): the count is the total of the very read the asset list makes with
 * "Mine" on, the link opens that list, and it is left out at 0, while
 * loading, on a failed read and without assets:read (no read made then).
 */

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, renderHook, screen } from '@testing-library/react'
import en from '@/lib/i18n/dictionaries/en/myWork.json'
import vi_ from '@/lib/i18n/dictionaries/vi/myWork.json'

const perms = new Set<string>()
let locale = 'en'
type AssetsState = {
  total: number
  totalCapped?: boolean
  isLoading: boolean
  isError: boolean
  hasLoaded: boolean
}
let state: AssetsState = { total: 0, isLoading: false, isError: false, hasLoaded: true }
const useAssets = vi.fn((_filters?: Record<string, unknown>) => state)

vi.mock('@/components/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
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
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({
    hasPermission: (p: string) => perms.has(p),
    can: (p: string) => perms.has(p),
  }),
}))
vi.mock('@/features/assets/hooks/use-assets', async (orig) => ({
  ...(await orig<object>()),
  useAssets: (f?: Record<string, unknown>) => useAssets(f),
}))

import { OwnedAssetsLink, useOwnedAssetCount } from '../components/owned-assets-link'
import { toSearchFilters } from '@/features/assets/lib/inventory-search-filters'

describe('Assets I own link', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms.clear()
    perms.add('assets:read')
    locale = 'en'
    state = { total: 3, isLoading: false, isError: false, hasLoaded: true }
  })

  it('opens the asset list with Mine on and shows its total', () => {
    render(<OwnedAssetsLink />)
    const link = screen.getByRole('link', { name: /Assets I own/ })
    expect(link.getAttribute('href')).toBe('/assets?owned_by=me')
    expect(link.textContent).toContain('3')
  })

  it('says "10,000+" when the count stopped', () => {
    state = { ...state, total: 10_000, totalCapped: true }
    render(<OwnedAssetsLink />)
    expect(screen.getByRole('link', { name: /Assets I own/ })).toHaveTextContent('10,000+')
  })

  it('counts with the same read as the list (only the page size differs)', () => {
    render(<OwnedAssetsLink />)
    const asked = useAssets.mock.calls[0][0] ?? {}
    const list = toSearchFilters({ ownedBy: 'me' })
    expect({ ...asked, pageSize: list.pageSize, skip: undefined }).toEqual({
      ...list,
      skip: undefined,
    })
    expect(asked.pageSize).toBe(1)
    expect(asked.skip).toBe(false)
  })

  it('is left out at 0, while loading and when the read fails', () => {
    state = { total: 0, isLoading: false, isError: false, hasLoaded: true }
    const { rerender } = render(<OwnedAssetsLink />)
    expect(screen.queryByRole('link')).toBeNull()

    state = { total: 0, isLoading: true, isError: false, hasLoaded: false }
    rerender(<OwnedAssetsLink />)
    expect(screen.queryByRole('link')).toBeNull()

    state = { total: 4, isLoading: false, isError: true, hasLoaded: true }
    rerender(<OwnedAssetsLink />)
    expect(screen.queryByRole('link')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('makes no asset read and shows nothing without assets:read', () => {
    perms.clear()
    const { container } = render(<OwnedAssetsLink />)
    expect(container.textContent).toBe('')
    for (const [f] of useAssets.mock.calls) expect(f?.skip).toBe(true)
  })

  it('makes no read until the page lets it start', () => {
    const { result } = renderHook(() => useOwnedAssetCount(false))
    expect(result.current).toBeUndefined()
    for (const [f] of useAssets.mock.calls) expect(f?.skip).toBe(true)
  })

  it('reads in Vietnamese', () => {
    locale = 'vi'
    render(<OwnedAssetsLink />)
    expect(screen.getByRole('link', { name: /Tài sản tôi sở hữu/ })).toBeTruthy()
  })
})
