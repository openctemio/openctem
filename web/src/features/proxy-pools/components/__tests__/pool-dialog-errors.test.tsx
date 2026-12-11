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
