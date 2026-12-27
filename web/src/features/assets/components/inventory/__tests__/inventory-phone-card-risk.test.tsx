/**
 * An asset card on a phone says in words what stands behind a risk of 0, as
 * the table's Risk column does. A dash read the same for an asset a scan had
 * cleared and for one nobody had scanned.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

vi.mock('../../asset-detail-sheet', () => ({
  AssetDetailSheet: ({ open, asset }: { open: boolean; asset: { name: string } }) =>
    open ? <div data-testid="drawer">{asset.name}</div> : null,
}))
vi.mock('@/features/scope', () => ({
  ScopeCheckBadge: () => null,
  useScopeCheck: () => ({ resultFor: () => undefined, data: undefined }),
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({ data: undefined, classAndLens: () => '' }),
}))
vi.mock('../../../hooks/use-asset-tags', () => ({ useAssetTags: () => ({ data: [] }) }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

import { I18nProvider } from '@/context/i18n-provider'
import { InventoryTable } from '../inventory-table'
import type { Asset } from '../../../types/asset.types'

const base = {
  id: '11111111-2222-3333-4444-555555555551',
  name: 'www.example.com',
  type: 'subdomain',
  status: 'active',
  criticality: 'medium',
  exposure: 'public',
  scope: 'external',
  findingCount: 0,
  riskScore: 0,
  riskScored: true,
  lastSeen: '2026-12-24T08:00:00Z',
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

beforeEach(() => setWidth(390))
afterEach(() => setWidth(1440))

/** The risk part of the card, without what only a screen reader hears. */
async function risk(locale: 'en' | 'vi', asset: object) {
  render(
    <I18nProvider locale={locale}>
      <InventoryTable
        assets={[{ ...base, ...asset } as unknown as Asset]}
        total={1}
        page={1}
        pageSize={20}
        onPageChange={() => {}}
        onSortChange={() => {}}
        resetSelectionKey={0}
        hasFilters={false}
      />
    </I18nProvider>
  )
  const card = await screen.findByTestId('asset-phone-card')
  const part = card.querySelector('[data-slot="asset-card-risk"]')!.cloneNode(true) as HTMLElement
  part.querySelectorAll('.sr-only').forEach((el) => el.remove())
  return part.textContent
}

const scanned = { lastScan: { at: '2026-12-24T08:00:00Z' } }

describe('asset card at 390 px: the risk in visible words', () => {
  it.each([
    ['never scanned', 'en', { lastScan: { at: null } }, /^Risk\s*Not scanned yet$/],
    ['never scanned', 'vi', { lastScan: { at: null } }, /Chưa được quét$/],
    ['scanned, nothing open', 'en', scanned, /^Risk\s*None found, Dec 24, 2026$/],
    ['scanned, nothing open', 'vi', scanned, /Không phát hiện, 24 thg 12, 2026$/],
    ['the last scan could not be read', 'en', {}, /^Risk\s*None known$/],
    ['open findings below 1', 'en', { ...scanned, findingCount: 2 }, /^Risk\s*Under 1$/],
    ['never scored', 'en', { riskScored: false }, /^Risk\s*Not yet scored$/],
    ['a score', 'en', { ...scanned, riskScore: 73 }, /^Risk\s*73$/],
  ] as const)('%s (%s)', async (_, locale, asset, words) => {
    expect(await risk(locale, asset)).toMatch(words)
  })

  it('is part of the card: a tap on it opens the drawer, and the card is named with it', async () => {
    await risk('en', { lastScan: { at: null } })
    expect(
      screen.getByRole('button', { name: /www\.example\.com.*Not scanned yet/ })
    ).toBeInTheDocument()
    expect(screen.queryByTestId('drawer')).toBeNull()
    const line = document.querySelector(
      '[data-testid="asset-phone-card"] [data-slot="asset-card-risk"]'
    )!
    fireEvent.click(line.querySelector('[data-slot="health-status"]') ?? line)
    expect(screen.getByTestId('drawer')).toHaveTextContent('www.example.com')
  })
})
