/**
 * A new repository gate policy may start from a suggestion (only when the
 * organization's policy lets more through): Use fills the repository and the
 * stricter settings, nothing is saved until Save; the organization policy
 * and an edited policy read no suggestions.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../api/use-ci', () => ({
  useSaveGatePolicy: () => ({ trigger: api.save, isMutating: false }),
  useDeleteGatePolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  useGatePolicies: () => ({ data: [], isLoading: false }),
}))
vi.mock('@/features/threat-model/hooks/use-threat-model-refs', () => ({
  useAssetNameMap: () => new Map(),
}))
vi.mock('../components/ci-repository-picker', () => ({
  CIRepositoryPicker: ({ value }: { value: string }) => <output data-testid="repo">{value}</output>,
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { PolicyDialog } = await import('../components/ci-gate-settings')

beforeEach(() => {
  api.get.mockReset()
  api.save.mockReset()
  api.save.mockResolvedValue({})
  api.get.mockResolvedValue({
    kind: 'ci-gate',
    suggestions: [
      {
        id: 'data.repository.r-1',
        source: 'data',
        tighten: true,
        text: 'ciGate.repository',
        params: { repository: 'payments-api', count: '6' },
        rule: {
          scope_type: 'repository',
          scope_id: 'r-1',
          mode: 'enforce',
          fail_on_severity: 'high',
          fail_on_kev: true,
          new_findings_only: true,
        },
      },
    ],
  })
})

describe('gate policy suggestions', () => {
  it('Use fills the repository and the settings; Save sends them', async () => {
    const user = userEvent.setup()
    render(<PolicyDialog policy={null} overrideCounts={{}} onClose={vi.fn()} onSaved={vi.fn()} />)
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/ci-gate')
    await user.click(
      await screen.findByRole('button', {
        name: /^Use: Tighten: Fail pipelines of payments-api on high and above/,
      })
    )
    expect(screen.getByTestId('repo')).toHaveTextContent('r-1')
    expect(api.save).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.save).toHaveBeenCalledTimes(1))
    expect(api.save.mock.calls[0][0].body).toMatchObject({
      scope_type: 'repository',
      scope_id: 'r-1',
      mode: 'enforce',
      fail_on_severity: 'high',
      fail_on_kev: true,
    })
  })

  it('the organization policy and an edited policy read no suggestions', () => {
    const { unmount } = render(
      <PolicyDialog
        policy={{ scope_type: 'tenant' } as never}
        overrideCounts={{}}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />
    )
    unmount()
    render(
      <PolicyDialog
        policy={{ id: 'p1', scope_type: 'repository', scope_id: 'r-9' } as never}
        overrideCounts={{}}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />
    )
    expect(api.get).not.toHaveBeenCalled()
  })
})
