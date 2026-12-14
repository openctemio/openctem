import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { PoolDialog } from '../pool-dialog'

// A pool dialog keeps Save pressable and names what is missing under the
// field, in the console's words, instead of a button that is disabled with no
// reason (UX-102).
const create = vi.fn()
vi.mock('../../api/use-proxy-pools', () => ({
  createProxyPool: (...a: unknown[]) => create(...a),
  invalidateProxyPools: vi.fn(),
  saveProxyEndpoints: vi.fn(),
  updateProxyPool: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('PoolDialog without a name', () => {
  it('names the missing field under it and sends nothing', async () => {
    render(<PoolDialog open onOpenChange={vi.fn()} pool={null} />)
    await userEvent.click(screen.getByRole('switch', { name: 'Enabled' }))
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeEnabled()
    await userEvent.click(save)
    expect(await screen.findByText('Give the pool a name.')).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveAttribute('aria-invalid', 'true')
    expect(create).not.toHaveBeenCalled()
  })
})

describe('PoolDialog enabled without a proxy', () => {
  it('keeps Save pressable and says what is missing on the list', async () => {
    create.mockClear()
    render(<PoolDialog open onOpenChange={vi.fn()} pool={null} />)
    await userEvent.type(screen.getByLabelText('Name'), 'Egress')
    // A new pool starts enabled with an empty list: Save used to sit disabled.
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeEnabled()
    await userEvent.click(save)
    const error = await screen.findByRole('alert')
    expect(error).toHaveTextContent('Add at least one proxy before enabling the pool')
    expect(screen.getByTestId('proxy-paste-list')).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByTestId('proxy-paste-list')).toHaveFocus()
    expect(create).not.toHaveBeenCalled()
  })

  it('shows the example in the list as a hint', () => {
    render(<PoolDialog open onOpenChange={vi.fn()} pool={null} />)
    expect(screen.getByTestId('proxy-paste-list')).toHaveAttribute(
      'placeholder',
      'e.g. socks5://user:pass@host:1080#label'
    )
  })
})
