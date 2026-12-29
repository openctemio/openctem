/**
 * What the assets list says it leaves out. A figure comes from a count of
 * exactly those assets, never from a difference of totals.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { TooltipProvider } from '@/components/ui/tooltip'
import { I18nProvider } from '@/context/i18n-provider'
import type { DataReach } from '@/features/shared/hooks/use-scoped-empty'
import { AllAssetsInventory } from '../all-assets-inventory'

const getMock = vi.fn()
const replaceMock = vi.fn()
const address = vi.hoisted(() => ({ query: '' }))
const person = vi.hoisted((): { reach: DataReach } => ({ reach: 'full' }))
vi.mock('@/features/shared/hooks/use-scoped-empty', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/shared/hooks/use-scoped-empty')>()),
  useDataReach: () => person.reach,
}))
vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (...a: unknown[]) => getMock(...a),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
  usePermissions: () => ({ can: () => true, permissions: [], tenantRole: 'admin' }),
}))
vi.mock('@/context/tenant-provider', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/context/bootstrap-provider', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/context/bootstrap-provider')>()),
  useBootstrapPermissions: () => ({ permissions: [], isLoading: false }),
  useBootstrapModules: () => ({
    moduleIds: ['assets', 'attack_surface'],
    modules: [],
    comingSoonModuleIds: [],
    betaModuleIds: [],
    notEntitledModuleIds: [],
    readOnlyModules: {},
    hasModule: () => true,
    isLoading: false,
  }),
  useBootstrapRiskLevels: () => ({ riskLevels: null, isLoading: false }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: replaceMock, refresh: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/assets',
  useSearchParams: () => new URLSearchParams(address.query),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

type Count = { total: number; capped?: boolean }
/** An organization by how many assets of each kind match. */
const organization = (c: {
  stats: number
  approved: Count
  hidden: Count
  provider?: Count
  outOfScope?: Count
}) =>
  getMock.mockImplementation((url: string) => {
    const u = new URL(url, 'http://localhost')
    if (u.pathname === '/api/v1/assets/stats') return Promise.resolve({ total: c.stats })
    if (u.pathname !== '/api/v1/assets') return Promise.resolve({ data: [], total: 0 })
    const attribution = u.searchParams.get('attribution') ?? ''
    const n =
      u.searchParams.get('out_of_scope') === 'only'
        ? c.outOfScope
        : attribution === 'provider_address'
          ? c.provider
          : attribution === 'unconfirmed'
            ? c.hidden
            : c.approved
    return Promise.resolve({
      data: [],
      total: n?.total ?? 0,
      ...(n?.capped ? { total_capped: true } : {}),
      page: 1,
      per_page: 20,
      total_pages: 1,
    })
  })

const renderList = (locale = 'en') =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <I18nProvider locale={locale}>
        <TooltipProvider>
          <AllAssetsInventory />
        </TooltipProvider>
      </I18nProvider>
    </SWRConfig>
  )
/** Waits until the page asked for its last count. */
const counted = () =>
  waitFor(() =>
    expect(
      getMock.mock.calls.some(([u]) => String(u).includes('attribution=provider_address'))
    ).toBe(true)
  )

describe('what the assets list leaves out', () => {
  beforeEach(() => {
    getMock.mockReset()
    replaceMock.mockReset()
    address.query = ''
    person.reach = 'full'
  })

  it.each([
    ['the total stops at 10,000', 48774, { total: 10000, capped: true }],
    ['the stats count archived assets', 30, { total: 25 }],
  ])('invents no number of hidden names when %s', async (_, stats, approved) => {
    organization({ stats, approved, hidden: { total: 0 }, provider: { total: 2 } })
    renderList()
    await screen.findByTestId('inventory-provider-chip')
    const chip = screen.getByTestId('inventory-hidden-chip')
    expect(chip).toHaveTextContent('Confirmed assets only')
    expect(chip.textContent).not.toMatch(/\d/)
  })

  it('asks for no count of hidden names while the list has rows', async () => {
    organization({ stats: 25, approved: { total: 25 }, hidden: { total: 7 } })
    renderList()
    await screen.findByTestId('inventory-hidden-chip')
    await counted()
    expect(getMock.mock.calls.some(([u]) => String(u).includes('attribution=unconfirmed'))).toBe(
      false
    )
  })

  it('says "10,000+" where a count stopped, for every chip', async () => {
    const many = { total: 10000, capped: true }
    organization({ stats: 48774, approved: many, hidden: many, provider: many, outOfScope: many })
    renderList()
    expect(await screen.findByTestId('inventory-provider-chip')).toHaveTextContent('(10,000+)')
    expect(await screen.findByTestId('out-of-scope-chip')).toHaveTextContent('(10,000+)')
  })

  it('does not call an organization empty while names wait for review', async () => {
    organization({ stats: 0, approved: { total: 0 }, hidden: { total: 3 } })
    renderList()
    await counted()
    const block = (await screen.findAllByTestId('assets-waiting'))[0]
    expect(block).toHaveTextContent('No confirmed assets yet')
    expect(within(block).getByRole('link', { name: 'Review' })).toHaveAttribute(
      'href',
      '/attack-surface/review'
    )
    expect(screen.queryByText('No assets in this organization yet')).toBeNull()
  })

  it('is no filter the person set: not counted, and Clear filters leaves it', async () => {
    address.query = 'criticalities=high&statuses=active'
    organization({ stats: 25, approved: { total: 25 }, hidden: { total: 7 } })
    renderList()
    const chip = await screen.findByTestId('inventory-hidden-chip')
    expect(chip).toHaveAttribute('data-locked', 'true')
    // Two filters are set, and the chip is not a third.
    expect(screen.getByRole('list', { name: 'Active filters' }).children).toHaveLength(2)
    expect(screen.getByRole('list', { name: 'Active filters' })).not.toContainElement(chip)
    await userEvent.click(document.querySelector('[data-slot="filter-chips-clear"]')!)
    await waitFor(() => expect(replaceMock).toHaveBeenCalled())
    const url = String(replaceMock.mock.calls.at(-1)![0])
    expect(url).not.toMatch(/criticalities|statuses|attribution/)
    expect(screen.getByTestId('inventory-hidden-chip')).toBeInTheDocument()
  })

  it.each([
    ['no name waits', 0, 'You cannot see any assets yet'],
    ['names wait', 3, 'No confirmed assets yet'],
  ])('tells a person with a narrower view the true reason when %s', async (_, hidden, says) => {
    person.reach = 'team'
    organization({ stats: 0, approved: { total: 0 }, hidden: { total: hidden } })
    renderList()
    expect((await screen.findAllByText(says)).length).toBeGreaterThan(0)
    const other = hidden ? 'You cannot see any assets yet' : 'No confirmed assets yet'
    expect(screen.queryByText(other)).toBeNull()
    expect(screen.queryByText('No assets in this organization yet')).toBeNull()
  })

  it('says an organization has no assets when nothing waits either', async () => {
    organization({ stats: 0, approved: { total: 0 }, hidden: { total: 0 } })
    renderList()
    expect(
      (await screen.findAllByText('No assets in this organization yet')).length
    ).toBeGreaterThan(0)
    expect(screen.queryByTestId('inventory-hidden-chip')).toBeNull()
  })
})
