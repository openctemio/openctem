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

// UX-390: an empty New pool marks every missing field on the first press, the
// top one focused, instead of one field per press with the lower one first.
describe('PoolDialog with nothing filled in', () => {
  it('marks the name and the list at once and focuses the name', async () => {
    create.mockClear()
    render(<PoolDialog open onOpenChange={vi.fn()} pool={null} />)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    const alerts = (await screen.findAllByRole('alert')).map((a) => a.textContent ?? '')
    expect(alerts).toHaveLength(3)
    expect(alerts[0]).toBe('Give the pool a name.')
    expect(alerts[1]).toBe('Choose where this proxy leads')
    expect(alerts[2]).toContain('Add at least one proxy before enabling the pool')
    const name = screen.getByLabelText('Name')
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByTestId('proxy-paste-list')).toHaveAttribute('aria-invalid', 'true')
    expect(name).toHaveFocus()
    expect(create).not.toHaveBeenCalled()

    // Fixing the name leaves the others marked: the next press goes to the
    // question, then to the list.
    await userEvent.type(name, 'Egress')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getAllByRole('radio')[0]).toHaveFocus()
    await userEvent.click(screen.getAllByRole('radio')[0])
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByTestId('proxy-paste-list')).toHaveFocus()
    expect(create).not.toHaveBeenCalled()
  })
})

describe('PoolDialog enabled without a proxy', () => {
  it('keeps Save pressable and says what is missing on the list', async () => {
    create.mockClear()
    render(<PoolDialog open onOpenChange={vi.fn()} pool={null} />)
    await userEvent.type(screen.getByLabelText('Name'), 'Egress')
    await userEvent.click(screen.getAllByRole('radio')[0])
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
