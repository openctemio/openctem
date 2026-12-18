/**
 * A new SLA policy starts from suggested windows: Use fills the name and the
 * windows it names, keeps the others, and creating it sends them.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
// One object, as SWR returns: a new one each render would re-seed the form
// on every render.
const effective = vi.hoisted(() => ({
  p0_days: 7,
  p1_days: 30,
  p2_days: 90,
  p3_days: 180,
  critical_days: 15,
  high_days: 45,
  medium_days: 120,
  low_days: 365,
  info_days: 0,
  kev_cap_days: 0,
  warning_threshold_pct: 80,
  escalation_enabled: false,
}))
vi.mock('../../api/use-sla-policies-api', () => ({
  useDefaultSlaPolicyApi: () => ({ data: effective, isLoading: false }),
  useCreateSlaPolicy: () => ({ trigger: api.create, isMutating: false }),
  useUpdateSlaPolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  invalidateSlaPoliciesCache: vi.fn(),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { SlaPolicyDialog } = await import('../sla-policy-dialog')

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.create.mockResolvedValue({ id: 'p1', name: 'x' })
  api.get.mockResolvedValue({
    kind: 'sla-policy',
    suggestions: [
      {
        id: 'data.kev',
        source: 'data',
        tighten: true,
        text: 'slaPolicy.kevData',
        params: { count: '2' },
        rule: { name: 'Known exploited within 14 days', kev_cap_days: 14 },
      },
    ],
  })
})

describe('SlaPolicyDialog suggestions', () => {
  it('Use fills the named windows and keeps the rest', async () => {
    const user = userEvent.setup()
    render(<SlaPolicyDialog open onOpenChange={() => {}} policy={null} />)
    await user.click(
      await screen.findByRole('button', { name: /^Use: Tighten: Fix known exploited/ })
    )
    expect(api.create).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Create policy' }))
    await waitFor(() => expect(api.create).toHaveBeenCalled())
    expect(api.create.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        name: 'Fix known exploited vulnerabilities within 14 days (2 open now)',
        kev_cap_days: 14,
        critical_days: 15,
        low_days: 365,
      })
    )
  })

  it('editing a policy reads no suggestions', () => {
    render(
      <SlaPolicyDialog
        open
        onOpenChange={() => {}}
        policy={
          {
            id: 'p1',
            name: 'Default',
            is_default: true,
            critical_days: 15,
            high_days: 45,
            medium_days: 120,
            low_days: 365,
            info_days: 0,
            warning_threshold_pct: 80,
            escalation_enabled: false,
          } as never
        }
      />
    )
    expect(api.get).not.toHaveBeenCalled()
    expect(screen.queryByTestId('rule-suggestions')).not.toBeInTheDocument()
  })
})
