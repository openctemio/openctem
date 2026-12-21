import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { CrownJewelToggleDialogs } from '../crown-jewel-dialogs'

const api = vi.hoisted(() => ({ patch: vi.fn(), post: vi.fn(), get: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
// The impact preview has its own tests; here it asks for a reason.
vi.mock('@/features/assets/components/asset-risk-impact-notice', () => ({
  AssetRiskImpactNotice: ({
    onStateChange,
    onReasonChange,
  }: {
    onStateChange: (s: { needsReason: boolean; blocked: boolean }) => void
    onReasonChange: (r: string) => void
  }) => {
    queueMicrotask(() => onStateChange({ needsReason: true, blocked: false }))
    return (
      <button type="button" onClick={() => onReasonChange('retired')}>
        give reason
      </button>
    )
  },
}))

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

beforeEach(() => {
  vi.clearAllMocks()
  api.patch.mockResolvedValue({})
})

describe('CrownJewelToggleDialogs', () => {
  it('marks an asset with why it matters', async () => {
    const onDone = vi.fn()
    wrap(
      <CrownJewelToggleDialogs
        target={{ id: 'a1', name: 'pay.example.com', isCrownJewel: false }}
        onClose={vi.fn()}
        onDone={onDone}
      />
    )
    expect(screen.getByText('Mark "pay.example.com" as a crown jewel?')).toBeInTheDocument()
    const mark = screen.getByRole('button', { name: 'Mark' })
    expect(mark).toBeDisabled()
    await userEvent.type(screen.getByRole('textbox'), 'Takes card payments')
    await userEvent.click(mark)
    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith('/api/v1/assets/a1/crown-jewel', {
        is_crown_jewel: true,
        business_impact_notes: 'Takes card payments',
      })
    )
    expect(onDone).toHaveBeenCalled()
  })

  it('removes a crown jewel only with the reason the impact asks for', async () => {
    wrap(
      <CrownJewelToggleDialogs
        target={{ id: 'a1', name: 'pay.example.com', isCrownJewel: true }}
        onClose={vi.fn()}
      />
    )
    const remove = await screen.findByRole('button', { name: 'Remove' })
    await waitFor(() => expect(remove).toBeDisabled())
    await userEvent.click(screen.getByRole('button', { name: 'give reason' }))
    await userEvent.click(remove)
    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith('/api/v1/assets/a1/crown-jewel', {
        is_crown_jewel: false,
        reason: 'retired',
      })
    )
  })
})
