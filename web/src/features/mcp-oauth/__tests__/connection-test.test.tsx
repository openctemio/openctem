import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { ConnectionTest } from '../components/connection-test'

const fetchMine = vi.hoisted(() => vi.fn())
vi.mock('../api/connections', () => ({ fetchMyConnections: fetchMine }))

describe('Test connection', () => {
  beforeEach(() => {
    fetchMine.mockReset()
    fetchMine.mockResolvedValue({ data: [] })
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({}) }))
    )
  })

  it('sends no API request until the person presses the button', async () => {
    render(<ConnectionTest />)
    expect(fetchMine).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button'))
    await waitFor(() => expect(fetchMine).toHaveBeenCalledTimes(1))
  })

  describe('a sign-in the application never received', () => {
    const lost = { client_name: 'Claude Code', allowed_at: '2026-12-29T23:50:00' }
    const run = async (props: Parameters<typeof ConnectionTest>[0]) => {
      fetchMine.mockResolvedValue({ data: [], not_received: lost })
      render(<ConnectionTest {...props} />)
      fireEvent.click(screen.getByRole('button'))
      return screen.findByText(/You allowed Claude Code at .*50.*has not received it/)
    }

    it('says when it was allowed and leads back to the sign-in', async () => {
      const again = vi.fn()
      expect(await run({ onSignInAgain: again })).toHaveTextContent(/within 1 minute/)
      fireEvent.click(screen.getByRole('button', { name: 'Back to the sign-in' }))
      expect(again).toHaveBeenCalled()
    })

    it('asks about another machine where the steps are for this computer', async () => {
      const other = vi.fn()
      expect(await run({ onOtherMachine: other })).toHaveTextContent(/another machine than/)
      fireEvent.click(screen.getByRole('button', { name: 'Steps for another machine' }))
      expect(other).toHaveBeenCalled()
    })

    it('is not mentioned when there is none', async () => {
      render(<ConnectionTest />)
      fireEvent.click(screen.getByRole('button'))
      await screen.findByText(/Nothing is connected yet/)
      expect(screen.queryByText(/has not received/)).toBeNull()
    })
  })
})
