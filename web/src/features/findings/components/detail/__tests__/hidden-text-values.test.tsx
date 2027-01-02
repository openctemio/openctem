/** Values hidden in a finding's written text, and showing them. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'

const m = vi.hoisted(() => ({ post: vi.fn(), can: true }))
vi.mock('@/lib/api/client', () => ({
  post: (...a: unknown[]) => m.post(...a),
  get: vi.fn(),
  put: vi.fn(),
  patch: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))
vi.mock('@/lib/permissions', () => ({
  Permission: { EvidenceReveal: 'findings:evidence:reveal' },
  useHasPermission: () => m.can,
}))
vi.mock('sonner', () => ({ toast: { info: vi.fn(), error: vi.fn(), success: vi.fn() } }))
const { HiddenTextValues } = await import('../finding-evidence-items')
const { FindingFixCard } = await import('../finding-fix-card')

const TEXT = 'Cookie: sid=«secret:cookie__kqzva#1»; again «secret:cookie__kqzva#1»'

describe('HiddenTextValues', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    m.can = true
    m.post.mockResolvedValue({ values: { '«secret:cookie__kqzva#1»': 'real-value' } })
  })

  it('shows nothing for a text that hides nothing', () => {
    const { container } = render(<HiddenTextValues findingId="f1" text="plain" />)
    expect(container.textContent).toBe('')
  })

  it('lists each hidden value once and shows it on request, for a minute', async () => {
    vi.useFakeTimers()
    try {
      render(<HiddenTextValues findingId="f1" text={TEXT} />)
      expect(screen.getAllByTestId('evidence-secret')).toHaveLength(1)
      await act(async () =>
        fireEvent.click(screen.getByRole('button', { name: 'Reveal cookie kqzva' }))
      )
      expect(m.post).toHaveBeenCalledWith('/api/v1/findings/f1/hidden-text/reveal', {
        placeholders: ['«secret:cookie__kqzva#1»'],
        purpose: 'view',
      })
      expect(screen.getByText('real-value')).toBeTruthy()
      act(() => vi.advanceTimersByTime(61_000))
      expect(screen.queryByText('real-value')).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  it('says next to the text which values are hidden', () => {
    render(<HiddenTextValues findingId="f1" text={TEXT} />)
    expect(screen.getByText('Hidden in this text (values of 4 or more characters)')).toBeTruthy()
  })

  it('offers no reveal without the permission', () => {
    m.can = false
    render(<HiddenTextValues findingId="f1" text={TEXT} />)
    expect(screen.getByTestId('evidence-secret')).toBeTruthy()
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('lists the values hidden in the fix of a finding that people wrote', () => {
    const fix = (source: string) =>
      ({
        id: 'f1',
        source,
        metadata: {},
        assets: [],
        remediation: { description: 'Revoke password=«secret:token__ccccc#1»' },
      }) as never
    const { rerender } = render(<FindingFixCard finding={fix('pentest')} />)
    expect(screen.getByRole('button', { name: 'Reveal token ccccc' })).toBeTruthy()
    rerender(<FindingFixCard finding={fix('dast')} />)
    expect(screen.queryByTestId('evidence-secret')).toBeNull()
  })
})
