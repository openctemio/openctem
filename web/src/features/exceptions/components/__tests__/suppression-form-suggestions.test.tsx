/**
 * A new exception may start from a suggestion that repeats findings already
 * closed the same way: Use fills the match and the type, the person still
 * gives the reason and the note, and nothing is sent until Create.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('../../api/use-suppressions-api', () => ({
  useCreateSuppression: () => ({ trigger: api.create, isMutating: false }),
  useUpdateSuppression: () => ({ trigger: vi.fn(), isMutating: false }),
}))

const { SuppressionFormDialog } = await import('../suppression-form-dialog')

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.get.mockResolvedValue({
    kind: 'suppression',
    suggestions: [
      {
        id: 'data.accepted_risk.nuclei.tls-old',
        source: 'data',
        tighten: false,
        text: 'suppression.acceptedRisk',
        params: { tool: 'nuclei', rule: 'tls-old', count: '4', open: '2' },
        rule: {
          name: 'Accepted risk: nuclei tls-old',
          suppression_type: 'accepted_risk',
          tool_name: 'nuclei',
          rule_id: 'tls-old',
        },
      },
    ],
  })
})

describe('SuppressionFormDialog suggestions', () => {
  it('Use fills the match and the type, never sends, and is not marked tighten', async () => {
    const user = userEvent.setup()
    render(<SuppressionFormDialog open onOpenChange={() => {}} />)
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/suppression')
    const use = await screen.findByRole('button', {
      name: 'Use: Exception for nuclei rule tls-old: 4 findings already accepted as a risk, 2 still open',
    })
    await user.click(use)
    expect(screen.getByLabelText(/^Name/)).toHaveValue('Accepted risk: nuclei tls-old')
    expect(screen.getByLabelText('Tool name')).toHaveValue('nuclei')
    expect(screen.getByLabelText('Rule ID')).toHaveValue('tls-old')
    expect(screen.getByLabelText(/^Type/)).toHaveTextContent('Accepted risk')
    expect(api.create).not.toHaveBeenCalled()
    // The reason and the note are still the person's: Create asks for them.
    await user.click(screen.getByRole('button', { name: /create exception/i }))
    expect(api.create).not.toHaveBeenCalled()
    expect(screen.getByText('Choose a reason.')).toBeInTheDocument()
  })

  it('editing an exception reads no suggestions', () => {
    render(
      <SuppressionFormDialog
        open
        onOpenChange={() => {}}
        rule={
          {
            id: 'r1',
            name: 'Existing',
            suppression_type: 'false_positive',
            rule_id: 'x',
            status: 'approved',
          } as never
        }
      />
    )
    expect(api.get).not.toHaveBeenCalled()
    expect(screen.queryByTestId('rule-suggestions')).not.toBeInTheDocument()
  })
})
