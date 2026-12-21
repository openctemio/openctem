import { describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

// Quick Scan from an asset list sends the asset ids, never the typed names:
// the server names each asset and refuses any the caller may not scan. The
// toast's "View run" opens the run that started.
const trigger = vi.fn()
const push = vi.fn()
const success = vi.fn()
vi.mock('../target-picker/selection-summary', () => ({ SelectionSummary: () => null }))
vi.mock('../scanner-select', async () => {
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
  useQuickScan: () => ({ trigger }),
  invalidateScanRunsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: undefined }) }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => false,
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => success(...a), error: vi.fn() },
}))

import { quickScanTargets, resolveCandidates, ScanAssetsDialog } from '../scan-assets-dialog'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const RUN = '33333333-3333-4333-8333-333333333333'

describe('ScanAssetsDialog request', () => {
  it('sends asset ids, not names, and links the started run', async () => {
    trigger.mockResolvedValue({
      scan_run_id: RUN,
      scan_id: 's',
      status: 'pending',
      target_count: 2,
    })
    render(
      <ScanAssetsDialog
        open
        onOpenChange={vi.fn()}
        candidates={[
          { id: A, label: 'a.example.com', target: 'a.example.com' },
          { id: B, label: 'b.example.com', target: 'b.example.com' },
          { id: 'cccccccc', label: 'none', target: '' },
        ]}
      />
    )
    await userEvent.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(trigger).toHaveBeenCalledTimes(1)
    const req = trigger.mock.calls[0][0]
    expect(req.asset_ids).toEqual([A, B])
    expect(req.targets).toBeUndefined()
    expect(req.scanner_name).toBe('nuclei')
    // Defaults are not sent: the server routes automatically.
    expect(req.sensor_preference).toBeUndefined()
    expect(req.scan_zone_id).toBeUndefined()
    const action = success.mock.calls[0][1].action
    await act(async () => action.onClick())
    expect(push).toHaveBeenCalledWith(`/scans/runs?run=${RUN}`)
  })
})

describe('quickScanTargets', () => {
  it('sends a candidate whose id is not an asset id as a typed target', () => {
    const { picked, targets } = resolveCandidates([
      { id: A, label: 'a', target: 'a.example.com' },
      { id: B, label: 'dup', target: 'a.example.com' },
      { id: 'x', label: 'typed', target: '192.0.2.1' },
    ])
    expect(quickScanTargets(picked, targets)).toEqual({ asset_ids: [A], targets: ['192.0.2.1'] })
    // Only what the cap allows.
    expect(quickScanTargets(picked, ['192.0.2.1'])).toEqual({
      asset_ids: undefined,
      targets: ['192.0.2.1'],
    })
  })
})
