import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import type { FindingDetail } from '../../../types'
import { FindingNotSeenBand } from '../finding-not-seen-band'

let perms: string[] = []
let retestable = true
const request = vi.fn()

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, v) => vars?.[v] ?? ''),
    locale: 'en',
  }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('../finding-retest', () => ({
  useRetestControl: () => ({ retestable, busy: false, request, strategy: undefined, check: null }),
  retestButtonText: () => ({ label: 'Retest now', title: 'Run the check' }),
}))

function finding(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 'f1',
    status: 'confirmed',
    observation: 'stale',
    lastSeenAt: '2026-11-05T09:00:00Z',
    isInKev: true,
    ...over,
  } as FindingDetail
}

beforeEach(() => {
  perms = ['findings:verify']
  retestable = true
  request.mockReset().mockResolvedValue(undefined)
})

describe('FindingNotSeenBand', () => {
  it('asks for a retest of a known exploited finding, after a confirmation', async () => {
    render(<FindingNotSeenBand finding={finding()} />)
    expect(screen.getByText(/Known exploited, and not seen since/)).toBeInTheDocument()
    expect(screen.getByText(/This does not mean it is fixed/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retest now' }))
    expect(request).not.toHaveBeenCalled()
    const buttons = await screen.findAllByRole('button', { name: 'Retest now' })
    fireEvent.click(buttons[buttons.length - 1])
    await waitFor(() => expect(request).toHaveBeenCalledWith('default'))
  })

  it('names the priority of a P0 that is not known exploited', () => {
    render(<FindingNotSeenBand finding={finding({ isInKev: false, priorityClass: 'P0' })} />)
    expect(screen.getByText(/Priority P0, and not seen since/)).toBeInTheDocument()
    expect(screen.queryByText(/Known exploited/)).not.toBeInTheDocument()
  })

  it('has no button without the right to verify, or when no retest can run', () => {
    perms = []
    const { unmount } = render(<FindingNotSeenBand finding={finding()} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    unmount()
    perms = ['findings:verify']
    retestable = false
    render(<FindingNotSeenBand finding={finding()} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('shows nothing for a finding that is seen, closed or not urgent', () => {
    for (const over of [
      { observation: 'present' as const },
      { status: 'resolved' as const },
      { isInKev: false, priorityClass: 'P1' as const },
    ]) {
      const { container, unmount } = render(<FindingNotSeenBand finding={finding(over)} />)
      expect(container).toBeEmptyDOMElement()
      unmount()
    }
  })
})
