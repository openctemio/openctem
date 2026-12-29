import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { SupportAccessSettings } from '../support-access-settings'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const answer = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

describe('Support access when its list cannot be read', () => {
  const fetchMock = vi.fn()
  beforeEach(() => {
    fetchMock
      .mockReset()
      .mockImplementation(async () => answer(500, { code: 'INTERNAL_ERROR', message: 'internal' }))
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('says so with a retry, never that nobody has access, and Retry brings the list', async () => {
    render(
      <SWRConfig
        value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
      >
        <SupportAccessSettings canRead isOwner />
      </SWRConfig>
    )
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent("Couldn't load support access")
    expect(screen.queryByText('No one from support has access.')).toBeNull()

    fetchMock.mockImplementation(async () => answer(200, { data: [] }))
    await userEvent.click(within(alert).getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No one from support has access.')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
