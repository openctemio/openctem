import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

import { encryptLeakedClearFields, useLeakedClearFields } from '../api/use-platform-settings'
import { LeakedClearFieldsSection } from '../components/leaked-clear-fields-section'
import { buildLeakedFieldsAttention } from '../lib/attention'

vi.mock('../api/use-platform-settings', () => ({
  encryptLeakedClearFields: vi.fn(),
  useLeakedClearFields: vi.fn(),
}))
vi.mock('../api/use-admin-system', () => ({
  useAdminSystem: () => ({ data: { backup: { reported: false, level: 0 } } }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

const mutate = vi.fn()
const count = (
  data?: { accounts: number; organizations: number; can_encrypt: boolean },
  error?: Error
) => vi.mocked(useLeakedClearFields).mockReturnValue({ data, error, mutate } as never)

beforeEach(() => vi.clearAllMocks())

describe('old leaked accounts with fields in clear text', () => {
  it('shows nothing when there are none, and says so when the count failed', () => {
    count({ accounts: 0, organizations: 0, can_encrypt: true })
    const { container, rerender } = render(<LeakedClearFieldsSection canEdit />)
    expect(container).toBeEmptyDOMElement()
    count(undefined, new Error('x'))
    rerender(<LeakedClearFieldsSection canEdit />)
    expect(screen.getByRole('alert')).toHaveTextContent("Couldn't load old leaked accounts")
  })

  it('encrypts only after the backup is confirmed and a reason is given', async () => {
    count({ accounts: 1200, organizations: 3, can_encrypt: true })
    vi.mocked(encryptLeakedClearFields).mockResolvedValue({
      encrypted: 1000,
      skipped: 0,
      left: 200,
    })
    render(<LeakedClearFieldsSection canEdit />)
    expect(screen.getByText(/1,200 leaked accounts in 3 organizations/)).toBeInTheDocument()
    expect(screen.getByText('This server knows of no backup.')).toBeInTheDocument()

    const button = screen.getByRole('button', { name: 'Encrypt them' })
    expect(button).toBeDisabled()
    await userEvent.click(screen.getByRole('checkbox', { name: 'I made a backup of the database' }))
    await userEvent.click(button)
    expect(encryptLeakedClearFields).not.toHaveBeenCalled()
    const dialog = within(screen.getByRole('alertdialog'))
    await userEvent.type(dialog.getByLabelText('Reason'), 'old import')
    await userEvent.click(dialog.getByRole('button', { name: 'Encrypt them' }))
    await waitFor(() =>
      expect(encryptLeakedClearFields).toHaveBeenCalledWith({
        backup_made: true,
        reason: 'old import',
      })
    )
    expect(vi.mocked(toast.warning).mock.calls[0][1]).toEqual({
      description: '200 accounts are left. Press the button again to go on.',
    })
    expect(mutate).toHaveBeenCalled()
  })

  it('offers no button to an administrator who may only read, or without a key', () => {
    count({ accounts: 1, organizations: 1, can_encrypt: true })
    const { rerender } = render(<LeakedClearFieldsSection canEdit={false} />)
    expect(screen.queryByRole('button')).toBeNull()
    count({ accounts: 1, organizations: 1, can_encrypt: false })
    rerender(<LeakedClearFieldsSection canEdit />)
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.getByText(/no encryption key/)).toBeInTheDocument()
  })

  it('is one line on the overview while some are left', () => {
    expect(buildLeakedFieldsAttention(undefined)).toEqual([])
    expect(buildLeakedFieldsAttention({ accounts: 0 })).toEqual([])
    expect(buildLeakedFieldsAttention({ accounts: 4 })[0]).toMatchObject({
      href: '/system/leaked-credentials#leaked-clear-fields',
      vars: { count: 4 },
    })
  })
})
