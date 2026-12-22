import { describe, expect, it, vi, beforeEach } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ScanReadiness } from '../target-picker/selection-summary'

// The selection summary decides readiness from the scope check (its own
// tests); here it reports what the test asks, and the dialog must count it.
let report: ((r: ScanReadiness) => void) | undefined
vi.mock('../target-picker/selection-summary', () => ({
  SelectionSummary: ({ onReadinessChange }: { onReadinessChange?: (r: ScanReadiness) => void }) => {
    report = onReadinessChange
    return null
  },
}))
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
const trigger = vi.hoisted(() => vi.fn())
const success = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useQuickScan: () => ({ trigger }),
  invalidateScanRunsCache: vi.fn(),
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: undefined }) }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => false,
}))
vi.mock('sonner', () => ({ toast: { success, error: vi.fn() } }))

import { ScanAssetsDialog, scanCounts } from '../scan-assets-dialog'

const two = [
  { id: 'a1', label: 'ok.example.com', target: 'ok.example.com' },
  { id: 'a2', label: 'out.example.com', target: 'out.example.com' },
]
const one = [two[0]]

const ready = (scannable: number, refused: number, unresolved: string[] = []): ScanReadiness => ({
  state: scannable === 0 ? 'blocked' : refused + unresolved.length > 0 ? 'partial' : 'ready',
  scannable,
  unresolved,
  refused,
})

describe('scanCounts', () => {
  it('counts what the check lets through, never fewer than it can know', () => {
    expect(scanCounts(2, null)).toEqual({ willScan: 2, leftOut: 0 })
    expect(scanCounts(2, ready(2, 0))).toEqual({ willScan: 2, leftOut: 0 })
    expect(scanCounts(2, ready(1, 1))).toEqual({ willScan: 1, leftOut: 1 })
    expect(scanCounts(2, ready(0, 2))).toEqual({ willScan: 0, leftOut: 2 })
    // An answer about another selection is not used.
    expect(scanCounts(3, ready(1, 1))).toEqual({ willScan: 3, leftOut: 0 })
    // A name that does not resolve is not called skipped.
    expect(scanCounts(2, ready(1, 0, ['gone.example.com']))).toEqual({ willScan: 2, leftOut: 0 })
  })
})

describe('ScanAssetsDialog counts what will be scanned', () => {
  beforeEach(() => {
    trigger.mockReset()
    trigger.mockResolvedValue({ scan_run_id: 'r1', target_count: 2 })
    success.mockReset()
  })

  it('says 2 targets when both are allowed, and in the notice', async () => {
    render(<ScanAssetsDialog open onOpenChange={vi.fn()} candidates={two} />)
    await act(async () => report?.(ready(2, 0)))
    expect(screen.getByText('Run an immediate scan against 2 targets.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(success.mock.calls[0][0]).toBe('Scan started for 2 targets')
  })

  it('says 1 target, 1 skipped when one is excluded, and in the notice', async () => {
    render(<ScanAssetsDialog open onOpenChange={vi.fn()} candidates={two} />)
    await act(async () => report?.(ready(1, 1)))
    expect(
      screen.getByText('Run an immediate scan against 1 target, 1 skipped by your scope rules.')
    ).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(success.mock.calls[0][0]).toBe(
      'Scan started for 1 target, 1 skipped by your scope rules'
    )
  })

  it('says nothing will be scanned and disables Start when all are excluded', async () => {
    render(<ScanAssetsDialog open onOpenChange={vi.fn()} candidates={two} />)
    await act(async () => report?.(ready(0, 2)))
    expect(screen.getByText(/Nothing will be scanned/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Start scan/ })).toBeDisabled()
  })

  it('keeps today wording when the check is not in or not available', async () => {
    render(<ScanAssetsDialog open onOpenChange={vi.fn()} candidates={two} />)
    expect(screen.getByText('Run an immediate scan against 2 targets.')).toBeInTheDocument()
    await act(async () => report?.({ state: 'unknown', scannable: 0, unresolved: [], refused: 0 }))
    expect(screen.getByText('Run an immediate scan against 2 targets.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(success.mock.calls[0][0]).toBe('Scan started for 2 targets')
  })

  it('one candidate, allowed: unchanged', async () => {
    render(<ScanAssetsDialog open onOpenChange={vi.fn()} candidates={one} />)
    await act(async () => report?.(ready(1, 0)))
    expect(screen.getByText('Run an immediate scan against 1 target.')).toBeInTheDocument()
  })
})
