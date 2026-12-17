/**
 * A new scan window policy starts from suggested blackouts: Use fills the
 * name, kind, tier, selector and weekly slots, and creating it sends them;
 * editing a policy shows no suggestions.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../api/use-scan-windows', () => ({
  createScanWindowPolicy: api.create,
  updateScanWindowPolicy: vi.fn(),
  invalidateScanWindows: vi.fn(),
  usePolicyPreview: () => ({ data: undefined, error: undefined, isLoading: false }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { PolicyDialog } = await import('../components/policy-dialog')
import type { SelectorOptions } from '../api/use-selector-options'

const sources = {
  options: {},
  names: {},
  canRead: {},
  loading: false,
} as unknown as SelectorOptions

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.create.mockResolvedValue({})
  api.get.mockResolvedValue({
    kind: 'scan-window',
    suggestions: [
      {
        id: 'data.tag.prod',
        source: 'data',
        tighten: true,
        text: 'scanWindow.tag',
        params: { tag: 'prod', count: '9' },
        rule: {
          name: 'No active scans of prod in business hours',
          kind: 'blackout',
          min_tier: 1,
          tags: ['prod'],
          slots: [{ days: [1, 2, 3, 4, 5], start: '08:00', end: '18:00' }],
        },
      },
    ],
  })
})

describe('PolicyDialog suggestions', () => {
  it('Use fills a blackout the person then creates', async () => {
    const user = userEvent.setup()
    render(<PolicyDialog open onOpenChange={() => {}} policy={null} sources={sources} />)
    await user.click(await screen.findByRole('button', { name: /^Use: Tighten: No active scans/ }))
    expect(api.create).not.toHaveBeenCalled()
    expect(screen.getByLabelText('Name')).toHaveValue(
      'No active scans of the 9 assets tagged prod on weekdays 08:00 to 18:00'
    )
    await user.click(screen.getByRole('button', { name: 'Create policy' }))
    expect(api.create).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: 'blackout',
        min_tier: 1,
        selector: expect.objectContaining({ tags: ['prod'] }),
        slots: [expect.objectContaining({ days: [1, 2, 3, 4, 5], start: '08:00', end: '18:00' })],
      })
    )
  })

  it('editing a policy reads no suggestions', () => {
    render(
      <PolicyDialog
        open
        onOpenChange={() => {}}
        policy={{
          id: 'p1',
          name: 'Nights',
          kind: 'allow',
          min_tier: 1,
          enabled: true,
          timezone: 'UTC',
          slots: [{ days: [1], start: '20:00', end: '23:00' }],
          selector: {},
        }}
        sources={sources}
      />
    )
    expect(api.get).not.toHaveBeenCalled()
    expect(screen.queryByTestId('rule-suggestions')).not.toBeInTheDocument()
  })
})
