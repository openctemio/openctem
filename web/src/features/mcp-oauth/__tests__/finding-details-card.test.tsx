/**
 * The switch that lets details of findings leave to connected applications:
 * turning it on asks first, turning it off does not.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'

import type { McpPolicy } from '../api/connections'

const set = vi.fn()
vi.mock('../api/connections', () => ({ setFindingDetails: (on: boolean) => set(on) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { FindingDetailsCard } from '../components/finding-details-card'

const NAME = 'Allow details and evidence'
const show = (on: boolean | undefined, canEdit = true) =>
  render(<FindingDetailsCard policy={{ finding_details: on } as McpPolicy} canEdit={canEdit} />)

describe('FindingDetailsCard', () => {
  beforeEach(() => set.mockReset().mockResolvedValue({}))

  it('is off when the server says nothing, and asks before it is turned on', async () => {
    show(undefined)
    const toggle = screen.getByRole('switch', { name: NAME })
    expect(toggle).not.toBeChecked()
    fireEvent.click(toggle)
    expect(set).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('what was sent cannot be taken back')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Allow' }))
    await waitFor(() => expect(set).toHaveBeenCalledWith(true))
  })

  it('is turned off with one click', async () => {
    show(true)
    fireEvent.click(screen.getByRole('switch', { name: NAME }))
    await waitFor(() => expect(set).toHaveBeenCalledWith(false))
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('cannot be changed by who may only read the settings', () => {
    show(true, false)
    expect(screen.getByRole('switch', { name: NAME })).toBeDisabled()
  })

  // API docs: specs/ai-rights.md, R2
  it.each([
    [true, false],
    [false, true],
  ])('for who may only turn it off: on %s, disabled %s', (on, disabled) => {
    render(
      <FindingDetailsCard policy={{ finding_details: on } as McpPolicy} canEdit={false} canStop />
    )
    const toggle = screen.getByRole('switch', { name: NAME })
    if (disabled) expect(toggle).toBeDisabled()
    else expect(toggle).toBeEnabled()
  })
})
