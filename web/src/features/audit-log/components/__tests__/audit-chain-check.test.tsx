import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'

const perms = vi.hoisted(() => ({ admin: true }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ isAdmin: () => perms.admin }),
}))
const client = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: client.get }))

import { AuditChainCheck } from '../audit-chain-check'

beforeEach(() => {
  perms.admin = true
  vi.clearAllMocks()
})

describe('AuditChainCheck', () => {
  it('is hidden for non-admins', () => {
    perms.admin = false
    const { container } = render(<AuditChainCheck />)
    expect(container).toBeEmptyDOMElement()
  })

  it('reports an intact chain', async () => {
    client.get.mockResolvedValue({ Total: 42, Verified: 42, OK: true, Breaks: null })
    render(<AuditChainCheck />)
    await userEvent.click(screen.getByRole('button', { name: 'Check integrity' }))
    expect(client.get).toHaveBeenCalledWith('/api/v1/audit-logs/verify')
    expect(await screen.findByTestId('audit-chain-ok')).toHaveTextContent(
      'Intact. Entries checked: 42'
    )
  })

  it('lists the breaks from a 409', async () => {
    client.get.mockRejectedValue(
      new ApiClientError('Conflict', 'UNKNOWN_ERROR', 409, {
        Total: 10,
        Verified: 9,
        OK: false,
        Breaks: [{ AuditLogID: 'x', ChainPosition: 7, Reason: 'hash_mismatch' }],
      })
    )
    render(<AuditChainCheck />)
    await userEvent.click(screen.getByRole('button', { name: 'Check integrity' }))
    const box = await screen.findByTestId('audit-chain-broken')
    expect(box).toHaveTextContent('Entries that no longer match what was written: 1 of 10')
    expect(box).toHaveTextContent('#7')
    expect(box).toHaveTextContent('Entry changed')
  })

  it('shows other errors', async () => {
    const err = new ApiClientError('Forbidden', 'FORBIDDEN', 403)
    client.get.mockRejectedValue(err)
    render(<AuditChainCheck />)
    await userEvent.click(screen.getByRole('button', { name: 'Check integrity' }))
    expect(
      await screen.findByText(getErrorMessage(err, 'Could not check the audit log.'))
    ).toBeInTheDocument()
    expect(screen.queryByTestId('audit-chain-ok')).toBeNull()
  })
})
