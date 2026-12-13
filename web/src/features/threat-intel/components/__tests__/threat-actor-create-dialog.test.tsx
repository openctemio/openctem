/**
 * Adding a threat actor with no name: the error sits under the Name field
 * and focus moves there, with no toast instead (UX-134, one form-error
 * pattern with New control and the indicator form).
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

const create = vi.fn()
vi.mock('../../api/use-threat-actors-api', async (orig) => ({
  ...(await orig<typeof import('../../api/use-threat-actors-api')>()),
  useCreateThreatActor: () => ({ trigger: create }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { CreateThreatActorDialog } from '../threat-actors-panel'

describe('CreateThreatActorDialog', () => {
  it('marks an empty name under the field, focuses it, and sends nothing', async () => {
    const user = userEvent.setup()
    render(<CreateThreatActorDialog open onOpenChange={vi.fn()} onCreated={vi.fn()} />)
    const submit = screen
      .getAllByRole('button')
      .find((b) => /add|create/i.test(b.textContent ?? ''))
    await user.click(submit!)
    const field = screen.getByRole('textbox', { name: /name/i })
    expect(field).toHaveAttribute('aria-invalid', 'true')
    expect(field).toHaveFocus()
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(toast.error).not.toHaveBeenCalled()
    expect(create).not.toHaveBeenCalled()
  })
})
