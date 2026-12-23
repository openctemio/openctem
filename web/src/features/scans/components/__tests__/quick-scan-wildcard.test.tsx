import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

import { QuickScanDialog } from '../quick-scan-dialog'
import { enter } from '@/test/user-input'

// No per-action timer hop: each hop waits a whole macrotask, which a busy machine stretches.
let user: ReturnType<typeof userEvent.setup>
beforeEach(() => {
  user = userEvent.setup({ delay: null })
})

// A wildcard typed into Quick Scan goes to the API as a scan target, the
// review shows what it expands to, and a refusal is worded in user terms.
const quickScan = vi.fn()
const previewPost = vi.fn()
vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useQuickScan: () => ({ trigger: quickScan }),
  invalidateScanRunsCache: vi.fn(),
  invalidateScanManagementStatsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-hooks', () => ({
  useSaveQuickScan: () => ({ trigger: vi.fn(), isMutating: false }),
  invalidateScanConfigsCache: vi.fn(),
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  post: (...args: unknown[]) => previewPost(...args),
}))
vi.mock('@/lib/api/tool-hooks', () => ({
  useTools: () => ({
    data: { items: [{ id: 't1', name: 'nuclei', display_name: 'Nuclei', is_active: true }] },
    isLoading: false,
  }),
  useToolAvailability: () => ({ data: undefined }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
// Show the review content of the summary without the toggle.
vi.mock('../target-picker/selection-summary', () => ({
  SelectionSummary: ({ review }: { review?: React.ReactNode }) => <div>{review}</div>,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.scrollIntoView ??= () => {}

async function fill(target: string) {
  await enter(user, screen.getByLabelText('Targets'), target)
  await user.click(screen.getByLabelText('Scanner'))
  await user.click(await screen.findByRole('option', { name: 'Nuclei' }))
}

describe('QuickScanDialog wildcard targets', () => {
  beforeEach(() => {
    quickScan.mockReset()
    previewPost.mockReset()
    previewPost.mockResolvedValue({ targets: [] })
    vi.mocked(toast.error).mockReset()
  })

  it('sends the wildcard as a target, with no scanner settings', async () => {
    quickScan.mockResolvedValue({
      scan_run_id: 'r',
      scan_id: 's',
      status: 'pending',
      target_count: 1,
    })
    render(<QuickScanDialog open onOpenChange={vi.fn()} />)
    await fill('*.example.net')
    await user.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(quickScan).toHaveBeenCalledWith({ targets: ['*.example.net'], scanner_name: 'nuclei' })
  })

  it('words a refused wildcard in user terms, not the server text', async () => {
    quickScan.mockRejectedValue(
      Object.assign(new Error('Target "*.x" in the scanner settings is a pattern'), {
        code: 'WILDCARD_TARGET',
        statusCode: 400,
      })
    )
    render(<QuickScanDialog open onOpenChange={vi.fn()} />)
    await fill('*.example.com')
    await user.click(screen.getByRole('button', { name: /Start scan/ }))
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled())
    const text = String(vi.mocked(toast.error).mock.calls[0][0])
    expect(text).toContain('*.example.com')
    expect(text).not.toContain('scanner settings')
  })

  it('shows the expansion: known, scanned, left out with reason, examples', async () => {
    previewPost.mockResolvedValue({
      targets: [
        {
          target: '*.example.net',
          kind: 'wildcard',
          known: 12,
          in_scope: 9,
          skipped: [{ reason: 'excluded', count: 3 }],
          excluded_rules: ['vpn.example.net'],
          sample: ['example.net', 'api.example.net'],
        },
      ],
    })
    render(<QuickScanDialog open onOpenChange={vi.fn()} />)
    await fill('*.example.net')
    // The preview follows the targets by a 400 ms pause, so on a slow machine it
    // can ask once before the scanner is chosen (without scanner_name) and again
    // after. Wait for the request that has the scanner, then read its answer.
    await vi.waitFor(() =>
      expect(previewPost).toHaveBeenCalledWith(
        expect.stringContaining('/quick/preview'),
        expect.objectContaining({ targets: ['*.example.net'], scanner_name: 'nuclei' })
      )
    )
    expect(await screen.findByText('12 known assets match')).toBeInTheDocument()
    expect(screen.getByText('9 will be scanned')).toBeInTheDocument()
    expect(screen.getByText('3 left out by exclusions or the deny list')).toBeInTheDocument()
    expect(screen.getByText('Examples: example.net, api.example.net')).toBeInTheDocument()
    expect(previewPost).toHaveBeenCalledWith(
      expect.stringContaining('/quick/preview'),
      expect.objectContaining({ targets: ['*.example.net'], scanner_name: 'nuclei' })
    )
  })

  it('with no known names offers discovery on the apex instead of failing', async () => {
    quickScan.mockResolvedValue({
      scan_run_id: 'r',
      scan_id: 's',
      status: 'pending',
      target_count: 1,
    })
    previewPost.mockResolvedValue({
      targets: [
        {
          target: '*.new.example.net',
          kind: 'wildcard',
          known: 0,
          in_scope: 1,
          discovery: { tool: 'subfinder', root: 'new.example.net' },
        },
      ],
    })
    render(<QuickScanDialog open onOpenChange={vi.fn()} />)
    await fill('*.new.example.net')
    await user.click(
      await screen.findByRole(
        'button',
        { name: /Run discovery on new.example.net/ },
        { timeout: 3000 }
      )
    )
    await waitFor(() =>
      expect(quickScan).toHaveBeenCalledWith({
        targets: ['new.example.net'],
        scanner_name: 'subfinder',
      })
    )
  })
})
