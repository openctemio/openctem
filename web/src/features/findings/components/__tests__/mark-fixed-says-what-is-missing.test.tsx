/**
 * UX-385: Mark fixed keeps its button pressable. Pressing it without a note
 * says so under the note and moves there; the reference example reads as an
 * example, not as typed text.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const post = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ post }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))
vi.mock('../../api/use-finding-groups', () => ({
  useRelatedCVEs: () => ({ data: undefined }),
}))

import { MarkFixedDialog } from '../mark-fixed-dialog'

function open() {
  render(
    <MarkFixedDialog
      open
      onOpenChange={() => {}}
      groupKey="CVE-2021-44228"
      groupType="cve"
      groupLabel="CVE-2021-44228"
      findingCount={3}
    />
  )
}

describe('Mark fixed says what is missing', () => {
  beforeEach(() => {
    post.mockReset()
    post.mockResolvedValue({ updated: 3, skipped: 0, assets_affected: 1 })
  })

  it('keeps the button pressable and asks for the note under its field', async () => {
    open()
    const submit = screen.getByRole('button', { name: /Submit fix applied/ })
    expect(submit).toBeEnabled()
    await userEvent.click(submit)
    expect(post).not.toHaveBeenCalled()
    const note = screen.getByLabelText(/What did you do to fix this/)
    expect(note).toHaveAttribute('aria-invalid', 'true')
    expect(note).toHaveAccessibleDescription('Say what you did to fix the issue.')
    expect(note).toHaveFocus()
  })

  it('drops the message when the note is typed and sends it', async () => {
    open()
    await userEvent.click(screen.getByRole('button', { name: /Submit fix applied/ }))
    await userEvent.type(
      screen.getByLabelText(/What did you do to fix this/),
      'Upgraded the library'
    )
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Submit fix applied/ }))
    expect(post).toHaveBeenCalledTimes(1)
    expect(post.mock.calls[0][1]).toMatchObject({ note: 'Upgraded the library' })
  })

  it('shows the reference example as an example', async () => {
    open()
    await userEvent.click(screen.getByRole('button', { name: 'Advanced options' }))
    expect(screen.getByLabelText(/Reference/)).toHaveAttribute(
      'placeholder',
      'e.g. commit:abc123, PR #456, KB5033898'
    )
  })
})
