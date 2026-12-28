/**
 * /attack-paths without a target: the assets an attacker could reach, most
 * urgent first (server/docs/specs/exposure-chains.md). The reads are answered at the
 * API client, so the permission each one needs is part of what is tested.
 */
import axe from 'axe-core'
import { SWRConfig } from 'swr'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const push = vi.fn()
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/attack-paths',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }))

let modules = true
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => modules,
}))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 'org-1' } }),
}))
let granted: string[] = []
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => granted.includes(p), isLoading: false }),
}))
vi.mock('@/features/remediation-hub/components/add-findings-to-task-dialog', () => ({
  AddFindingsToTaskDialog: ({ findings }: { findings: { id: string }[] }) => (
    <div data-testid="task-dialog">{findings.map((f) => f.id).join(',')}</div>
  ),
}))
const get = vi.fn()
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: (url: string) => get(url),
}))

import AttackPathsPage from '../attack-paths/page'

const LIST = '/api/v1/attack-surface/exposure-chains'
const ALL = [
  'attack_surface:paths:read',
  'findings:read',
  'findings:remediation:write',
  'assets:read',
]

type Hop = { asset_id: string; name: string; asset_type: string; exposure: string } & {
  hidden?: boolean
  required?: boolean
}
const hop = (id: string, name: string, more: Partial<Hop> = {}): Hop => ({
  asset_id: id,
  name,
  asset_type: 'host',
  exposure: 'private',
  ...more,
})
const HIDDEN: Hop = { hidden: true, asset_id: '', name: '', asset_type: '', exposure: '' }
const chain = (hops: Hop[], more: Record<string, unknown> = {}) => {
  const last = hops[hops.length - 1]
  return {
    entry_point_id: hops[0].asset_id,
    entry_point_name: hops[0].name,
    target_id: last.asset_id,
    target_name: last.name,
    target_criticality: 'high',
    is_crown_jewel: false,
    hops,
    length: hops.length - 1,
    kev_count: 0,
    critical_count: 1,
    score: 10,
    ...more,
  }
}
const direct = (n: number) => chain([hop(`d${n}`, `web-${n}.example.com`)])
const many = (n: number) => Array.from({ length: n }, (_, i) => direct(i + 1))

const detailOf = (id: string, finding: object | null) => ({
  target: 'n0',
  nodes: [
    {
      key: 'n0',
      role: 'target',
      asset_id: id,
      name: 'x',
      asset_type: 'host',
      open_findings: 1,
      kev_findings: 1,
      ...(finding ? { finding } : {}),
    },
  ],
  edges: [],
  paths: [{ nodes: ['n0'], length: 0, kev_steps: 1 }],
  choke_points: [],
  total_paths: 1,
  capped: false,
  computed_at: '2026-01-01T00:00:00Z',
})
const FINDING = {
  id: 'f-1',
  title: 'Old VPN software',
  cve_id: 'CVE-2026-30112',
  severity: 'high',
  kev: true,
}

let list: { chains: object[]; summary?: object } | Error | 'pending'
const answer = (chains: object[], summary: object = {}) => {
  list = {
    chains,
    summary: {
      entry_points: 1,
      targets_at_risk: chains.length,
      total_chains: chains.length,
      has_relationship_data: true,
      ...summary,
    },
  }
}

const open = (query = '') => {
  window.history.replaceState(null, '', `/attack-paths${query}`)
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <AttackPathsPage />
    </SWRConfig>
  )
}
const rows = () => screen.getAllByRole('row').slice(1)
const EMPTY = /Nothing urgent reachable|No relationships yet/

beforeEach(() => {
  granted = ALL
  modules = true
  push.mockReset()
  get.mockReset().mockImplementation((url: string) => {
    if (url === LIST) {
      if (list === 'pending') return new Promise(() => {})
      return list instanceof Error ? Promise.reject(list) : Promise.resolve(list)
    }
    return Promise.resolve(detailOf(url.split('/').pop()!, FINDING))
  })
})

describe('/attack-paths list: the rows', () => {
  it('says an asset with no step before it is directly on the internet, without internal words', async () => {
    answer([direct(1)])
    open()
    const name = await screen.findByRole('link', { name: 'web-1.example.com' })
    expect(name).toHaveAttribute('href', '/attack-paths?target=d1')
    expect(rows()[0]).toHaveTextContent('Directly on the internet')
    expect(document.body.textContent).not.toMatch(/\b(Entry|Target|score)\b/)
  })

  it('names the steps before the asset, never the asset again', async () => {
    answer([chain([hop('a', 'vpn-gw'), hop('b', 'jump-host'), hop('c', 'billing-db')])])
    open()
    await screen.findByRole('link', { name: 'billing-db' })
    const path = within(rows()[0]).getByTestId('possible-path')
    expect(path).toHaveTextContent(/^Through vpn-gw.*jump-host$/)
    expect(path).not.toHaveTextContent('billing-db')
  })

  it('folds a long path to its first and last step', async () => {
    answer([
      chain([
        hop('a', 'one'),
        hop('b', 'two'),
        hop('c', 'three'),
        hop('d', 'four'),
        hop('e', 'end'),
      ]),
    ])
    open()
    await screen.findByRole('link', { name: 'end' })
    const path = within(rows()[0]).getByTestId('possible-path')
    expect(path).toHaveTextContent(/one.*2 steps.*four/)
    expect(path).not.toHaveTextContent('two')
  })

  it('shows known exploited findings once per row, and draws no bar', async () => {
    answer([chain([hop('c', 'billing-db')], { kev_count: 2, critical_count: 3 })])
    open()
    await screen.findByRole('link', { name: 'billing-db' })
    expect(document.querySelectorAll('[data-slot=kev-badge]')).toHaveLength(1)
    expect(rows()[0]).toHaveTextContent('KEV 2')
    expect(rows()[0]).toHaveTextContent('3 critical')
    expect(screen.queryByRole('progressbar')).toBeNull()
    // The word is explained where it is used.
    expect(screen.getByRole('columnheader', { name: /Findings/ })).toHaveTextContent(
      /used in real attacks/
    )
  })

  it('keeps the order of the API', async () => {
    answer([direct(3), direct(1), direct(2)])
    open()
    await screen.findByRole('link', { name: 'web-3.example.com' })
    expect(rows().map((r) => within(r).getByRole('link').textContent)).toEqual([
      'web-3.example.com',
      'web-1.example.com',
      'web-2.example.com',
    ])
  })

  it('shows a step outside the access without a name or a link, in the row and the detail', async () => {
    answer([chain([HIDDEN, hop('c', 'billing-db')])])
    open()
    await screen.findByRole('link', { name: 'billing-db' })
    const path = within(rows()[0]).getByTestId('possible-path')
    expect(path).toHaveTextContent('Outside your access')
    expect(within(path).queryByRole('link')).toBeNull()
    fireEvent.click(screen.getByRole('link', { name: 'billing-db' }))
    const steps = within(await screen.findByRole('dialog')).getByTestId('path-steps')
    const hidden = within(steps).getByText('Outside your access').closest('li')!
    expect(within(hidden).queryByRole('link')).toBeNull()
  })
})

describe('/attack-paths list: search and filter', () => {
  it('offers a search only from six assets', async () => {
    answer(many(5))
    const five = open()
    await screen.findByRole('link', { name: 'web-1.example.com' })
    expect(screen.queryByRole('searchbox')).toBeNull()
    five.unmount()
    answer(many(6))
    open()
    await screen.findByRole('link', { name: 'web-1.example.com' })
    expect(screen.getByRole('searchbox')).toBeInTheDocument()
    expect(screen.getByText('6 assets, most urgent first')).toBeInTheDocument()
  })

  it('keeps the search a link carries, however few the assets', async () => {
    answer(many(5))
    open('?q=web-2')
    await screen.findByRole('link', { name: 'web-2.example.com' })
    expect(screen.getByRole('searchbox')).toHaveValue('web-2')
    expect(rows()).toHaveLength(1)
  })

  it('finds an asset by a step on its path, and writes the search to the address', async () => {
    answer([...many(6), chain([hop('v', 'vpn-gw'), hop('c', 'billing-db')])])
    open()
    await screen.findByRole('link', { name: 'billing-db' })
    await userEvent.type(screen.getByRole('searchbox'), 'vpn')
    await waitFor(() => expect(rows()).toHaveLength(1))
    expect(rows()[0]).toHaveTextContent('billing-db')
    expect(window.location.search).toBe('?q=vpn')
  })

  it('filters by what is shown, and ignores a value it does not know', async () => {
    answer([...many(6), chain([hop('v', 'vpn-gw'), hop('c', 'billing-db')], { kev_count: 1 })])
    const kev = open('?show=kev')
    await screen.findByRole('link', { name: 'billing-db' })
    expect(rows()).toHaveLength(1)
    kev.unmount()
    open('?show=whatever')
    await screen.findByRole('link', { name: 'billing-db' })
    expect(rows()).toHaveLength(7)
  })

  it('says plainly when only the first ones are listed', async () => {
    answer(many(100), { total_chains: 240 })
    open()
    await screen.findByRole('link', { name: 'web-1.example.com' })
    expect(screen.getByText('Showing the first 100 of 240')).toBeInTheDocument()
    expect(screen.queryByText(/most urgent first/)).toBeNull()
    expect(screen.getByRole('searchbox')).toHaveAttribute('placeholder', 'Search these 100')
  })
})

describe('/attack-paths list: room for the columns', () => {
  const PX_PER_CHAR = 7
  const realWidth = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth')
  // jsdom has no layout: the frame is as wide as the table's on an 1100 px
  // window, and a measured line is as wide as the text it shows.
  beforeEach(() => {
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, value: 776 })
    const real = Element.prototype.getBoundingClientRect
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: Element
    ) {
      if (!this.parentElement?.hasAttribute('data-measure-columns')) return real.call(this)
      const chars = Array.from(this.children, (line) => {
        const shown = line.cloneNode(true) as Element
        shown.querySelectorAll('.sr-only').forEach((el) => el.remove())
        return shown.textContent?.length ?? 0
      })
      return new DOMRect(0, 0, Math.max(...chars) * PX_PER_CHAR, 20)
    })
  })
  afterEach(() => {
    vi.restoreAllMocks()
    if (realWidth) Object.defineProperty(HTMLElement.prototype, 'clientWidth', realWidth)
    else delete (HTMLElement.prototype as unknown as Record<string, unknown>).clientWidth
  })

  it('keeps the findings beside a long name and a long path on an 1100 px window', async () => {
    const name = `${'a'.repeat(48)}.example.com`
    expect(name).toHaveLength(60)
    answer([
      chain(
        [
          hop('a', 'vpn-gateway-01.example.com'),
          hop('b', 'jump-host-01.example.com'),
          hop('c', name),
        ],
        {
          kev_count: 1101,
          critical_count: 1237,
        }
      ),
    ])
    open()
    await screen.findByRole('link', { name })
    expect(screen.getByRole('columnheader', { name: /Findings/ })).toBeInTheDocument()
    expect(rows()[0]).toHaveTextContent('1,237 critical')
  })
})

describe('/attack-paths with a target', () => {
  it('opens every path to that asset, as old links did', async () => {
    answer(many(2))
    open('?target=d1')
    expect(await screen.findByRole('link', { name: 'Back to list' })).toBeInTheDocument()
    expect(get).toHaveBeenCalledWith('/api/v1/attack-surface/attack-paths/d1')
  })
})

describe('/attack-paths list: states', () => {
  it('reads and shows the list with only the right to read paths', async () => {
    granted = ['attack_surface:paths:read']
    answer(many(2))
    open()
    expect(await screen.findByRole('link', { name: 'web-1.example.com' })).toBeInTheDocument()
  })

  it('says there is no access without the right to read paths, and asks for nothing', () => {
    granted = ['assets:read']
    answer([])
    open()
    expect(screen.getByText(/do not have access/i)).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(EMPTY)
    expect(get).not.toHaveBeenCalled()
  })

  it('offers Retry when the read fails, never an empty list', async () => {
    list = new Error('boom')
    open()
    expect(await screen.findByRole('button', { name: /Retry|Try again/ })).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(EMPTY)
  })

  it('claims nothing while the read is not finished', () => {
    list = 'pending'
    open()
    expect(screen.getByRole('heading', { level: 1, name: 'Attack paths' })).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(EMPTY)
  })

  it('says what an empty list is based on', async () => {
    answer([])
    open()
    expect(await screen.findByText('Nothing urgent reachable from the internet')).toBeVisible()
    expect(screen.getByText(/assets you can see and the relationships known today/)).toBeVisible()
  })

  it('leads to the assets when there is no relationship yet', async () => {
    answer([], { has_relationship_data: false })
    open()
    expect(await screen.findByText('No relationships yet')).toBeVisible()
    expect(screen.getByRole('link', { name: 'Go to assets' })).toHaveAttribute('href', '/assets')
  })

  it('says why only direct assets are listed when no relationship is known', async () => {
    answer(many(2), { has_relationship_data: false })
    open()
    await screen.findByRole('link', { name: 'web-1.example.com' })
    expect(screen.getByText(/Longer paths need relationships between assets/)).toBeVisible()
  })

  it('has no axe violations', async () => {
    answer(many(7))
    const { container } = open()
    await screen.findByRole('link', { name: 'web-1.example.com' })
    const res = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false }, region: { enabled: false } },
    })
    expect(res.violations.map((v) => v.id)).toEqual([])
  }, 30000)
})

describe('/attack-paths list: the detail of an asset', () => {
  const path = (more = {}) =>
    chain(
      [
        hop('a', 'vpn-gw', { required: true }),
        hop('b', 'jump-host'),
        hop('c', 'billing-db', { required: true }),
      ],
      { kev_count: 1, critical_count: 3, ...more }
    )

  it('opens on a click, shows the likeliest finding, and Escape returns the focus', async () => {
    answer([path()])
    open()
    const name = await screen.findByRole('link', { name: 'billing-db' })
    fireEvent.click(name)
    const sheet = await screen.findByRole('dialog', { name: 'billing-db' })
    expect(await within(sheet).findByText('Old VPN software')).toBeInTheDocument()
    expect(within(sheet).getByRole('link', { name: 'Open finding' })).toHaveAttribute(
      'href',
      '/findings/f-1'
    )
    expect(within(sheet).getByText('1 known exploited, 3 critical')).toBeInTheDocument()
    expect(within(sheet).getByText('One finding can be in both.')).toBeInTheDocument()
    expect(
      within(sheet).getByRole('link', { name: 'See all findings of this asset' })
    ).toHaveAttribute('href', '/findings?asset_id=c&informational=true')
    expect(
      within(sheet).getByRole('link', { name: 'See every path to this asset' })
    ).toHaveAttribute('href', '/attack-paths?target=c')
    fireEvent.keyDown(sheet, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(name).toHaveFocus())
  })

  it('leaves a Ctrl click to the browser', async () => {
    answer([path()])
    open()
    const name = await screen.findByRole('link', { name: 'billing-db' })
    // jsdom has no navigation: what matters is that the click is not taken over.
    let taken = false
    const seen = (e: Event) => {
      taken = e.defaultPrevented
      e.preventDefault()
    }
    window.addEventListener('click', seen)
    fireEvent.click(name, { ctrlKey: true })
    window.removeEventListener('click', seen)
    expect(taken).toBe(false)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(name).toHaveAttribute('href', '/attack-paths?target=c')
  })

  it('marks only the steps that every path uses', async () => {
    answer([path()])
    open()
    fireEvent.click(await screen.findByRole('link', { name: 'billing-db' }))
    const steps = within(await screen.findByRole('dialog')).getByTestId('path-steps')
    const marked = within(steps).getAllByText('Every known path uses this step')
    expect(marked).toHaveLength(1)
    expect(marked[0].closest('li')).toHaveTextContent('vpn-gw')
  })

  it('offers a task only with the right to write it and the module on', async () => {
    answer([path()])
    const all = open()
    fireEvent.click(await screen.findByRole('link', { name: 'billing-db' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Create task' }))
    expect(await screen.findByTestId('task-dialog')).toHaveTextContent('f-1')
    all.unmount()

    granted = ALL.filter((p) => p !== 'findings:remediation:write')
    const readOnly = open()
    fireEvent.click(await screen.findByRole('link', { name: 'billing-db' }))
    await screen.findByRole('link', { name: 'Open finding' })
    expect(screen.queryByRole('button', { name: 'Create task' })).toBeNull()
    readOnly.unmount()

    granted = ALL
    modules = false
    open()
    fireEvent.click(await screen.findByRole('link', { name: 'billing-db' }))
    await screen.findByRole('link', { name: 'Open finding' })
    expect(screen.queryByRole('button', { name: 'Create task' })).toBeNull()
  })

  it('leaves out what leads to findings for someone who may not open them', async () => {
    granted = ['attack_surface:paths:read', 'assets:read']
    answer([path()])
    open()
    fireEvent.click(await screen.findByRole('link', { name: 'billing-db' }))
    const sheet = await screen.findByRole('dialog')
    expect(within(sheet).queryByText('Most likely way in')).toBeNull()
    expect(within(sheet).queryByRole('link', { name: /findings/ })).toBeNull()
    expect(get).toHaveBeenCalledTimes(1)
  })
})
