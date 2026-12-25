/**
 * A change on a validation page reads the whole list again, every page of it:
 * the figures follow a row that sits behind the first 100. The hooks and the
 * cache are the real ones; only the server is a fake.
 */
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}

type Row = Record<string, unknown> & { id: string }
const db = vi.hoisted(() => ({ tests: [] as Row[], simulations: [] as Row[] }))

vi.mock('@/lib/api/client', async (orig) => {
  const table = (url: string) => (url.includes('/control-tests') ? db.tests : db.simulations)
  return {
    ...(await orig<typeof import('@/lib/api/client')>()),
    get: async (url: string) => {
      const u = new URL(url, 'http://localhost')
      if (!/^\/api\/v1\/(control-tests|simulations)$/.test(u.pathname)) return []
      const size = Number(u.searchParams.get('per_page'))
      const from = (Number(u.searchParams.get('page') ?? 1) - 1) * size
      const rows = table(url)
      return { data: rows.slice(from, from + size).map((r) => ({ ...r })), total: rows.length }
    },
    post: async (url: string, body: Row) => {
      const run = url.match(/\/simulations\/([^/]+)\/run$/)
      if (run) {
        Object.assign(
          db.simulations.find((s) => s.id === run[1])!,
          { last_result: 'bypassed' }
        )
        return { result: 'bypassed' }
      }
      db.tests.push({ ...body, id: 'new', status: 'untested' })
      return {}
    },
    patch: async (url: string, body: Row) => {
      Object.assign(
        db.tests.find((c) => url.includes(`/${c.id}/`))!,
        { status: body.status }
      )
      return {}
    },
  }
})
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/control-testing',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/lib/permissions/hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/hooks')>()),
  usePermissions: () => ({
    permissions: ['validation:read', 'validation:write'],
    tenantRole: 'admin',
    isLoading: false,
    can: () => true,
    canAny: () => true,
    canAll: () => true,
    isAtLeast: () => true,
  }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'admin' } }),
}))
vi.mock('@/features/validation/components/validation-coverage-card', () => ({
  ValidationCoverageCard: () => null,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => true }))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { mutate, SWRConfig } from 'swr'
import AttackSimulationPage from '../attack-simulation/page'
import ControlTestingPage from '../control-testing/page'

/** The page on the app's own cache; without the 2 s in which a repeated read is skipped between tests. */
const show = (page: React.ReactNode) =>
  render(<SWRConfig value={{ dedupingInterval: 0 }}>{page}</SWRConfig>)
/** The figure on a tile of the metric strip. */
const tile = (label: RegExp) => {
  const strip = document.querySelector<HTMLElement>('[data-slot="metric-strip"]')!
  return within(strip).getByRole('button', { name: label }).textContent
}
/** Chooses a value in a select of the open dialog, through its form control. */
const choose = (value: string) => {
  const select = [...document.querySelectorAll('select')].find((s) =>
    [...s.options].some((o) => o.value === value)
  )!
  fireEvent.change(select, { target: { value } })
}

beforeEach(async () => {
  db.tests = Array.from({ length: 120 }, (_, i) => ({
    id: `c${i}`,
    name: `Control ${i}`,
    framework: 'SOC 2',
    control_id: `X-${i}`,
    status: 'pass',
    risk_level: 'low',
  }))
  db.simulations = Array.from({ length: 120 }, (_, i) => ({
    id: `s${i}`,
    name: `Sim ${i}`,
    status: i === 0 ? 'active' : 'draft',
    simulation_type: 'atomic',
    last_result: '',
    detection_rate: 0,
  }))
  await mutate(() => true, undefined, { revalidate: false })
})

it('counts a control test right after it was created', async () => {
  show(<ControlTestingPage />)
  await waitFor(() => expect(tile(/Controls/)).toContain('120'))
  fireEvent.click(screen.getByRole('button', { name: /Add control test/ }))
  const dialog = screen.getByRole('dialog')
  fireEvent.change(dialog.querySelector('#ct-name')!, { target: { value: 'New one' } })
  choose('SOC 2')
  fireEvent.submit(dialog.querySelector('form')!)
  await waitFor(() => expect(tile(/Controls/)).toContain('121'))
  expect(tile(/Untested/)).toContain('1')
  // The dialog closes after the last read: nothing of this test runs on into the next.
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
})

it('counts a result right after it was recorded', async () => {
  show(<ControlTestingPage />)
  await waitFor(() => expect(tile(/Controls/)).toContain('120'))
  expect(tile(/Failed/)).toContain('0')
  fireEvent.click(screen.getAllByRole('button', { name: /Record a test result for/ })[0])
  choose('fail')
  fireEvent.submit(screen.getByRole('dialog').querySelector('form')!)
  await waitFor(() => expect(tile(/Failed/)).toContain('1'))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  expect(tile(/Controls/)).toContain('120')
})

it('counts the result of a simulation right after its run', async () => {
  show(<AttackSimulationPage />)
  await waitFor(() => expect(tile(/Simulations/)).toContain('120'))
  expect(tile(/Bypassed/)).toContain('0')
  const run = screen
    .getAllByRole('button', { name: 'Run' })
    .find((b) => !b.hasAttribute('disabled'))
  await userEvent.click(run!)
  await userEvent.click(await screen.findByRole('button', { name: 'Run simulation' }))
  await waitFor(() => expect(tile(/Bypassed/)).toContain('1'))
})
