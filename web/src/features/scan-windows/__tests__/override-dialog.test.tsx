import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { ApiClientError } from '@/lib/api/error-handler'

const createMock = vi.fn()
vi.mock('@/features/scan-windows/api/use-scan-windows', () => ({
  createScanWindowOverride: (...args: unknown[]) => createMock(...args),
  invalidateScanWindows: vi.fn(),
}))

import { OverrideDialog } from '@/features/scan-windows/components/override-dialog'

function fill() {
  fireEvent.change(screen.getByLabelText('Reason'), {
    target: { value: 'incident 4711 needs a rescan' },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Override' }))
}

describe('OverrideDialog', () => {
  it('sends the reason and duration for every policy; the re-verification is the shared dialog', async () => {
    const onOpenChange = vi.fn()
    createMock.mockResolvedValue({ id: 'o1' })
    render(<OverrideDialog open onOpenChange={onOpenChange} policies={[]} />)
    // No authenticator-only field: any re-verification factor is accepted.
    expect(screen.queryByLabelText('Authentication code')).toBeNull()
    fill()
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
    expect(createMock).toHaveBeenCalledWith({
      policy_id: undefined,
      reason: 'incident 4711 needs a rescan',
      duration_minutes: 60,
    })
  })

  it('shows a refusal in the dialog', async () => {
    createMock.mockImplementation(async () => {
      throw new ApiClientError(
        'a bug-bounty window cannot be lifted',
        'WINDOW_OVERRIDE_NOT_ALLOWED',
        400
      )
    })
    render(<OverrideDialog open onOpenChange={vi.fn()} policies={[]} />)
    fill()
    expect(await screen.findByTestId('override-error')).toBeInTheDocument()
  })

  it('does not send without a reason', () => {
    createMock.mockClear()
    render(<OverrideDialog open onOpenChange={vi.fn()} policies={[]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Override' }))
    expect(createMock).not.toHaveBeenCalled()
  })
})
