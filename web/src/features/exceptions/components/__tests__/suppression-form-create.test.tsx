import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEventLib from '@testing-library/user-event'
import { toast } from 'sonner'

import { PERSON_CLOSURE_REASONS } from '@/features/findings/lib/closure'
import type { SuppressionType } from '../../types'
import { SuppressionFormDialog, reasonStatusOf, refusedField } from '../suppression-form-dialog'

const create = vi.fn()
let userEvent = userEventLib.setup()

vi.mock('../../api/use-suppressions-api', () => ({
  useCreateSuppression: () => ({ trigger: create, isMutating: false }),
  useUpdateSuppression: () => ({ trigger: vi.fn(), isMutating: false }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const can = vi.fn((_permission: string) => true)
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: (permission: string) => can(permission),
}))

const TYPE_LABEL: Record<SuppressionType, string> = {
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  wont_fix: "Won't fix",
}

async function choose(trigger: HTMLElement, option: string | RegExp) {
  await userEvent.click(trigger)
  await userEvent.click(await screen.findByRole('option', { name: option }))
}

async function fill(type: SuppressionType) {
  render(<SuppressionFormDialog open onOpenChange={() => {}} />)
  await userEvent.type(screen.getByLabelText(/^Name/), 'Test fixtures')
  await userEvent.type(screen.getByLabelText('Rule ID'), 'semgrep.sql-injection')
  await choose(screen.getByLabelText(/^Type/), TYPE_LABEL[type])
}

describe('SuppressionFormDialog create', () => {
  // jsdom has no scrollIntoView; the select scrolls its chosen option into view.
  Element.prototype.scrollIntoView = vi.fn()

  beforeEach(() => {
    userEvent = userEventLib.setup()
    create.mockReset()
    create.mockResolvedValue({})
  })

  it.each<SuppressionType>(['false_positive', 'accepted_risk', 'wont_fix'])(
    'creates a %s rule with a reason of its own catalog and the note',
    async (type) => {
      await fill(type)
      const reasonTrigger = screen.getByLabelText(/^Reason/)
      await userEvent.click(reasonTrigger)
      const options = await screen.findAllByRole('option')
      // The picker offers exactly the reasons of the type's catalog.
      expect(options).toHaveLength(PERSON_CLOSURE_REASONS[reasonStatusOf(type)]!.length)
      await userEvent.click(options[0])
      await userEvent.type(screen.getByLabelText(/^Description/), 'Only test fixtures match.')
      await userEvent.click(screen.getByRole('button', { name: /create exception/i }))
      expect(create).toHaveBeenCalledTimes(1)
      const body = create.mock.calls[0][0]
      expect(body.suppression_type).toBe(type)
      expect(PERSON_CLOSURE_REASONS[reasonStatusOf(type)]).toContain(body.reason_code)
      expect(body.description).toBe('Only test fixtures match.')
    }
  )

  it.each([
    [
      'its own approval failed',
      { status: 'pending', tier: 'single' },
      true,
      'Exception submitted for approval',
      'It is saved, but your own approval failed. Another person can approve it, or you can delete it and create it again.',
    ],
    [
      'its own approval failed and the person may not delete',
      { status: 'pending', tier: 'single' },
      false,
      'Exception submitted for approval',
      'Another person can approve it.',
    ],
    [
      'another person decides',
      { status: 'pending', tier: 'peer' },
      true,
      'Exception submitted for approval',
      'Another person can approve it.',
    ],
    [
      'approved at once',
      { status: 'approved', tier: 'single' },
      true,
      'Exception created and approved',
      undefined,
    ],
  ])('says what happens next: %s', async (_case, answer, mayDelete, title, description) => {
    can.mockReturnValue(mayDelete)
    vi.mocked(toast.success).mockClear()
    create.mockResolvedValue(answer)
    await fill('false_positive')
    await userEvent.click(screen.getByLabelText(/^Reason/))
    await userEvent.click((await screen.findAllByRole('option'))[0])
    await userEvent.type(screen.getByLabelText(/^Description/), 'Only test fixtures match.')
    await userEvent.click(screen.getByRole('button', { name: /create exception/i }))
    await waitFor(() => expect(toast.success).toHaveBeenCalledTimes(1))
    const [shown, options] = vi.mocked(toast.success).mock.calls[0]
    expect(shown).toBe(title)
    expect(options?.description).toBe(description)
  })

  it('asks for the reason and the note under their fields instead of sending', async () => {
    await fill('false_positive')
    await userEvent.click(screen.getByRole('button', { name: /create exception/i }))
    expect(create).not.toHaveBeenCalled()
    expect(screen.getByText('Choose a reason.')).toBeInTheDocument()
    expect(screen.getByText('Say why the exception is safe.')).toBeInTheDocument()
    expect(screen.getByLabelText(/^Reason/)).toHaveAttribute('aria-invalid', 'true')
  })

  // UX-385: Create is pressable from the start; one press marks every
  // missing field and moves to the first, and nothing is sent.
  it('marks every missing field on one press of an empty form', async () => {
    render(<SuppressionFormDialog open onOpenChange={() => {}} />)
    const createButton = screen.getByRole('button', { name: /create exception/i })
    expect(createButton).toBeEnabled()
    await userEvent.click(createButton)
    expect(create).not.toHaveBeenCalled()
    const name = screen.getByLabelText(/^Name/)
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(name).toHaveAccessibleDescription('Give the exception a name.')
    expect(screen.getByText('Choose a reason.')).toBeInTheDocument()
    expect(screen.getByText('Say why the exception is safe.')).toBeInTheDocument()
    expect(screen.getByLabelText('Rule ID')).toHaveAccessibleDescription(
      'Provide a rule ID or a path pattern so the exception can match findings.'
    )
    expect(screen.getByLabelText('Path pattern')).toHaveAttribute('aria-invalid', 'true')
    await waitFor(() => expect(name).toHaveFocus())
    // Typing the name takes its message away; the others stay until given.
    await userEvent.type(name, 'Test fixtures')
    expect(screen.queryByText('Give the exception a name.')).not.toBeInTheDocument()
    expect(screen.getByText('Choose a reason.')).toBeInTheDocument()
  })

  it('shows its example values as examples, not as typed text', () => {
    render(<SuppressionFormDialog open onOpenChange={() => {}} />)
    expect(screen.getByLabelText('Tool name')).toHaveAttribute('placeholder', 'e.g. semgrep')
    expect(screen.getByLabelText('Rule ID')).toHaveAttribute(
      'placeholder',
      'e.g. semgrep.sql-injection'
    )
    expect(screen.getByLabelText('Path pattern')).toHaveAttribute('placeholder', 'e.g. tests/**')
  })

  it('drops a reason that does not belong to the new type', async () => {
    await fill('accepted_risk')
    await choose(screen.getByLabelText(/^Reason/), 'Risk accepted')
    await choose(screen.getByLabelText(/^Type/), 'False positive')
    expect(
      within(screen.getByLabelText(/^Reason/)).getByText('Choose a reason')
    ).toBeInTheDocument()
  })

  it('puts a refusal of the API under the field it is about', async () => {
    create.mockRejectedValue(
      new Error('this rule needs a description of at least 40 characters (high tier)')
    )
    await fill('wont_fix')
    await choose(screen.getByLabelText(/^Reason/), "Won't fix")
    await userEvent.type(screen.getByLabelText(/^Description/), 'Short note')
    await userEvent.click(screen.getByRole('button', { name: /create exception/i }))
    expect(
      await screen.findByText(/needs a description of at least 40 characters/)
    ).toBeInTheDocument()
    expect(screen.getByLabelText(/^Description/)).toHaveAttribute('aria-invalid', 'true')
  })
})

describe('refusedField', () => {
  it('maps the API messages to the fields', () => {
    expect(refusedField('reason_code is required: one of [risk_accepted]')).toBe('reason')
    expect(refusedField('description is required: say why the rule is safe')).toBe('description')
    expect(refusedField('rule needs at least one criterion')).toBeNull()
  })
})
