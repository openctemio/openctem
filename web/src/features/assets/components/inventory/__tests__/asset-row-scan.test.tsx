/**
 * The row menu's Scan: only for scans:write + scans:execute on a type scans
 * reach; "Scan now" asks the scan gate once, for that row, after its menu
 * opens, and starts a quick scan by asset id; other network types open the New
 * scan form with the asset; a repository is dimmed with the reason.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, act } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({
  perms: new Set<string>(),
  attribution: undefined as unknown,
  error: undefined as unknown,
  attributionFor: [] as Array<string | null>,
  scannable: true as boolean | undefined,
  trigger: vi.fn(),
  push: vi.fn(),
  success: vi.fn(),
}))

vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => state.perms.has(p) }),
  useHasPermission: () => false,
}))
vi.mock('@/features/asset-types', () => ({
  useAssetTypeRegistry: () => ({ registry: undefined }),
  isScannableAssetType: () => state.scannable,
}))
vi.mock('../../../hooks/use-asset-attribution', () => ({
  useAssetAttribution: (id: string | null) => {
    state.attributionFor.push(id)
    return {
      attribution: id ? state.attribution : undefined,
      error: id ? state.error : undefined,
      mutate: vi.fn(),
    }
  },
}))
vi.mock('@/features/scans/components/lazy-dialogs', async () => ({
  LazyScanAssetsDialog: (await import('@/features/scans/components/scan-assets-dialog'))
    .ScanAssetsDialog,
}))
vi.mock('@/features/scans/components/target-picker/selection-summary', () => ({
  SelectionSummary: () => null,
}))
vi.mock('@/features/scans/components/scanner-select', async () => {
  const React = await import('react')
  return {
    useScannerOptions: () => ({
      options: [],
      availability: null,
      isLoading: false,
      error: undefined,
    }),
    ScannerSelect: ({ onChange }: { onChange: (v: string) => void }) => {
      React.useEffect(() => onChange('nuclei'), [onChange])
      return null
    },
  }
})
vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useQuickScan: () => ({ trigger: state.trigger }),
  invalidateScanRunsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: undefined }) }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: state.push }) }))
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => state.success(...a), error: vi.fn(), warning: vi.fn() },
}))

import { AssetRowMenu } from '../asset-row-menu'
import type { Asset } from '../../../types/asset.types'

const ID = '11111111-2222-4333-8444-555555555555'
const RUN = '33333333-3333-4333-8333-333333333333'
const asset = (type: string, name = 'app.example.com') =>
  ({ id: ID, name, type }) as unknown as Asset

async function open(a: Asset) {
  render(<AssetRowMenu asset={a} typeView={null} />)
  await userEvent.click(screen.getByRole('button', { name: `Actions for ${a.name}` }))
}

beforeEach(() => {
  state.perms = new Set(['scans:write', 'scans:execute'])
  state.attribution = { active_checks_allowed: true, state: 'confirmed' }
  state.error = undefined
  state.attributionFor = []
  state.scannable = true
  state.trigger.mockReset()
  state.push.mockReset()
  state.success.mockReset()
})

describe('row Scan now', () => {
  it('starts exactly one quick scan by asset id and links its run', async () => {
    state.trigger.mockResolvedValue({ scan_run_id: RUN, scan_id: 's', status: 'pending' })
    await open(asset('domain'))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Scan now' }))
    await userEvent.click(await screen.findByRole('button', { name: /Start scan/ }))
    expect(state.trigger).toHaveBeenCalledTimes(1)
    const req = state.trigger.mock.calls[0][0]
    expect(req.asset_ids).toEqual([ID])
    expect(req.targets).toBeUndefined()
    await act(async () => state.success.mock.calls[0][1].action.onClick())
    expect(state.push).toHaveBeenCalledWith(`/scans/runs?run=${RUN}`)
  })

  it('asks the scan gate only after the menu opens, for that row', async () => {
    render(
      <>
        <AssetRowMenu asset={asset('domain')} typeView={null} />
        <AssetRowMenu
          asset={{ ...asset('domain', 'b.example.com'), id: 'other' } as Asset}
          typeView={null}
        />
      </>
    )
    expect(state.attributionFor.every((x) => x === null)).toBe(true)
    await userEvent.click(screen.getByRole('button', { name: 'Actions for app.example.com' }))
    expect(state.attributionFor).toContain(ID)
    expect(state.attributionFor).not.toContain('other')
  })

  it('is dimmed with the plain reason when scans cannot reach the asset, and sends nothing', async () => {
    state.attribution = {
      active_checks_allowed: false,
      state: 'discovered',
      active_checks_blocked_by: 'unattributed',
    }
    await open(asset('subdomain'))
    const item = await screen.findByRole('menuitem', { name: /Scan now/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Scans skip this asset: no scope entry covers it')
    await userEvent.click(item)
    expect(screen.queryByTestId('scan-assets-dialog')).not.toBeInTheDocument()
    expect(state.trigger).not.toHaveBeenCalled()
  })

  it.each([
    [
      'the scope answer says excluded',
      {},
      { active_checks_allowed: true, state: 'confirmed', scope_status: 'excluded' },
    ],
    [
      'the scan gate gives the code excluded',
      {},
      { active_checks_allowed: true, state: 'confirmed', blocked_code: 'excluded' },
    ],
    [
      "the row's own triage says excluded, even while the gate loads and though ownership allows it",
      { triage: { scopeStatus: 'excluded', scanRefusalCode: 'excluded', scanAllowed: false } },
      undefined,
    ],
    [
      "the row's triage says excluded while ownership allows it",
      { triage: { scopeStatus: 'excluded' } },
      { active_checks_allowed: true, state: 'confirmed', scope_status: 'in_scope' },
    ],
  ])('is dimmed with the exclusion reason when %s', async (_name, extra, attribution) => {
    state.attribution = attribution
    await open({ ...asset('domain', 'excluded.example.com'), ...extra } as Asset)
    const item = await screen.findByRole('menuitem', { name: /Scan now/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('An active scope exclusion covers this target.')
    await userEvent.click(item)
    expect(screen.queryByTestId('scan-assets-dialog')).not.toBeInTheDocument()
    expect(state.trigger).not.toHaveBeenCalled()
  })

  it('is not clickable while the gate loads, and when it fails', async () => {
    state.attribution = undefined
    await open(asset('ip_address', '192.0.2.10'))
    let item = await screen.findByRole('menuitem', { name: /Scan now/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Checking whether scans can reach this asset')
    state.error = new Error('boom')
    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getByRole('button', { name: /Actions for/ }))
    item = await screen.findByRole('menuitem', { name: /Scan now/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Could not check whether scans can reach this asset')
  })

  it.each([['scans:write'], ['scans:execute']])(
    'has no item and no request without %s',
    async (p) => {
      state.perms.delete(p)
      await open(asset('domain'))
      expect(screen.queryByRole('menuitem', { name: /Scan/ })).not.toBeInTheDocument()
      expect(state.attributionFor.every((x) => x === null)).toBe(true)
    }
  )

  it('has no item for a type scans cannot reach', async () => {
    state.scannable = false
    await open(asset('domain'))
    expect(screen.queryByRole('menuitem', { name: /Scan/ })).not.toBeInTheDocument()
  })
})

describe('row Scan for other types', () => {
  it('opens the New scan form with the asset filled in, with no gate request', async () => {
    await open(asset('host', 'host.example.com'))
    const item = await screen.findByRole('menuitem', { name: 'Scan…' })
    const href = item.getAttribute('href') ?? ''
    expect(href).toContain('/scans?new=scan')
    expect(href).toContain(`assets=${ID}`)
    expect(state.attributionFor.every((x) => x === null)).toBe(true)
  })

  it('dims a repository with the reason and links the group page only with group rights', async () => {
    await open(asset('repository', 'example-org/api'))
    const item = await screen.findByRole('menuitem', { name: /^Scan/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('A repository is scanned through an asset group')
    expect(screen.queryByRole('menuitem', { name: 'Open asset groups' })).not.toBeInTheDocument()
  })

  it('links a repository to the asset groups for someone who may read them', async () => {
    state.perms.add('assets:groups:read')
    await open(asset('repository', 'example-org/api'))
    expect(await screen.findByRole('menuitem', { name: 'Open asset groups' })).toHaveAttribute(
      'href',
      '/assets/groups'
    )
  })

  it('dims a type with no network address', async () => {
    await open(asset('mobile_app', 'Example App'))
    const item = await screen.findByRole('menuitem', { name: /^Scan/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('has no address to scan')
  })
})
