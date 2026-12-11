/** Adding an indicator: what is wrong shows beside the field, a duplicate says so. */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({
  calls: 0,
  fail: null as null | (Error & { statusCode?: number }),
}))
const create = async () => {
  state.calls += 1
  if (state.fail) throw state.fail
}
vi.mock('../../api/use-iocs-api', async (orig) => ({
  ...(await orig<typeof import('../../api/use-iocs-api')>()),
  useIOCs: () => ({ data: { items: [] }, error: undefined, isLoading: false, mutate: vi.fn() }),
  useCreateIOC: () => ({ trigger: create }),
  useDeleteIOC: () => ({ trigger: vi.fn() }),
  useIOCMatches: () => ({ data: undefined, isLoading: false, error: undefined }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { IOCsPanel } from '../iocs-panel'

async function openDialog() {
  render(<IOCsPanel />)
  await userEvent.click(screen.getByRole('button', { name: 'Add indicator' }))
  return screen.findByRole('dialog')
}

beforeEach(() => {
  state.calls = 0
  state.fail = null
})

describe('Add indicator dialog', () => {
  it('says what is wrong under Value and Confidence, not in a toast', async () => {
    await openDialog()
    await userEvent.click(screen.getByRole('button', { name: 'Add indicator', hidden: false }))
    expect(await screen.findByText('Enter a value for the indicator.')).toBeTruthy()
    expect(state.calls).toBe(0)
    await userEvent.type(screen.getByLabelText(/Value/), '999.1.1.1')
    const conf = screen.getByLabelText(/Confidence/)
    await userEvent.clear(conf)
    await userEvent.type(conf, '150')
    const buttons = screen.getAllByRole('button', { name: 'Add indicator' })
    await userEvent.click(buttons[buttons.length - 1])
    expect(await screen.findByText(/Enter an IPv4 or IPv6 address/)).toBeTruthy()
    expect(screen.getByText('Confidence is a number from 0 to 100.')).toBeTruthy()
    expect(state.calls).toBe(0)
  })

  it('a second add of the same value says it already exists, beside the value', async () => {
    state.fail = Object.assign(new Error('conflict'), { statusCode: 409 })
    await openDialog()
    await userEvent.type(screen.getByLabelText(/Value/), '198.51.100.77')
    const buttons = screen.getAllByRole('button', { name: 'Add indicator' })
    await userEvent.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(screen.getByText('This indicator already exists in the list.')).toBeTruthy()
    )
  })
})
