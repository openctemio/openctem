import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import type { HeldResult, HeldResultDetail } from '@/lib/api/sensor-result-hooks'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/sensors',
  useSearchParams: () => new URLSearchParams(),
}))
const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsRead: 'sensors:read', SensorsWrite: 'sensors:write' },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
const api = vi.hoisted(() => ({
  list: [] as HeldResult[],
  detail: undefined as HeldResultDetail | undefined,
  listCalls: [] as unknown[],
  accept: vi.fn(),
  discard: vi.fn(),
  mutate: vi.fn(),
}))
vi.mock('@/lib/api/sensor-result-hooks', () => ({
  useHeldResults: (filters: unknown, enabled: boolean) => {
    api.listCalls.push({ filters, enabled })
    return {
      data: enabled
        ? { data: api.list, total: api.list.length, page: 1, per_page: 25, total_pages: 1 }
        : undefined,
      error: undefined,
      isLoading: false,
      mutate: api.mutate,
    }
  },
  useHeldResult: (id: string | null) => ({
    data: id ? api.detail : undefined,
    error: undefined,
    mutate: api.mutate,
  }),
  acceptHeldResult: api.accept,
  discardHeldResult: api.discard,
}))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { HeldResultSheet, HeldResultsPanel } from '../held-results-panel'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const item: HeldResult = {
  id: 'q1',
  sensor_id: 's1',
  sensor_name: 'edge-dmz',
  sensor_type: 'scanner',
  protocol: 'v2',
  route: 'ingest',
  report_id: 'r1',
  tool_name: 'nuclei',
  reason: 'no_command',
  assets_count: 2,
  findings_count: 1,
  payload_size: 100,
  status: 'pending',
  applied: 'no',
  created_at: new Date().toISOString(),
}

beforeEach(() => {
  perms.granted = new Set(['sensors:read', 'sensors:write'])
  api.list = [item]
  api.listCalls = []
  api.detail = {
    ...item,
    preview: {
      assets: [{ ref: 'a', type: 'domain', value: 'app.example.com' }],
      findings: [{ title: 'Exposed panel', severity: 'high' }],
      assets_omitted: 1,
      findings_omitted: 0,
    },
  }
  vi.clearAllMocks()
})

describe('HeldResultsPanel', () => {
  it('renders nothing and requests nothing without sensors:write', () => {
    perms.granted = new Set(['sensors:read'])
    const { container } = render(<HeldResultsPanel />)
    expect(container).toBeEmptyDOMElement()
    expect(api.listCalls.every((c) => (c as { enabled: boolean }).enabled === false)).toBe(true)
  })

  it('lists waiting results by default', () => {
    render(<HeldResultsPanel />)
    expect(screen.getAllByText('edge-dmz').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Assets: 2, findings: 1').length).toBeGreaterThan(0)
    expect(api.listCalls[0]).toMatchObject({ filters: { status: 'pending', page: 1 } })
  })
})

describe('HeldResultSheet', () => {
  it('shows the preview and accepts', async () => {
    api.accept.mockResolvedValue({
      assets_created: 1,
      assets_updated: 1,
      findings_created: 1,
      findings_updated: 0,
      findings_auto_reopened: 0,
    })
    const onChanged = vi.fn()
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={onChanged} />)
    expect(screen.getByText('app.example.com')).toBeInTheDocument()
    expect(screen.getByText('Exposed panel')).toBeInTheDocument()
    expect(screen.getByText('1 more not shown')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Accept' }))
    await waitFor(() => expect(api.accept).toHaveBeenCalledWith('q1'))
    expect(onChanged).toHaveBeenCalled()
    expect(toasts.success).toHaveBeenCalledWith('Applied. Assets: 2, findings: 1')
  })

  it('asks before discarding', async () => {
    api.discard.mockResolvedValue(undefined)
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Discard' }))
    expect(api.discard).not.toHaveBeenCalled()
    expect(screen.getByText('Discard this result?')).toBeInTheDocument()
    const buttons = screen.getAllByRole('button', { name: 'Discard' })
    await userEvent.click(buttons[buttons.length - 1])
    await waitFor(() => expect(api.discard).toHaveBeenCalledWith('q1'))
  })

  it('says that the report is stored when only the item is left to close', async () => {
    api.detail = { ...api.detail!, applied: 'yes' }
    api.discard.mockResolvedValue(undefined)
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={vi.fn()} />)
    expect(screen.getByText('Accept it again to close this item.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Discard' }))
    expect(
      screen.getByText(
        'The report is already stored: its assets and findings stay. Only the held copy is deleted.'
      )
    ).toBeInTheDocument()
    expect(screen.queryByText(/never applied/)).toBeNull()
    const buttons = screen.getAllByRole('button', { name: 'Discard' })
    await userEvent.click(buttons[buttons.length - 1])
    await waitFor(() => expect(toasts.success).toHaveBeenCalledWith('Held copy deleted'))
  })

  it('does not ask to accept a discarded item whose report was stored', () => {
    api.detail = { ...api.detail!, status: 'discarded', applied: 'yes' }
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={vi.fn()} />)
    expect(screen.getByText('Yes')).toBeInTheDocument()
    expect(screen.queryByText('Accept it again to close this item.')).toBeNull()
  })

  it('says what happened when an accept stored the report but did not close the item', async () => {
    api.accept.mockRejectedValue(
      new ApiClientError('conflict', 'HELD_RESULT_STORED_NOT_CLOSED', 409)
    )
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Accept' }))
    await waitFor(() =>
      expect(toasts.error).toHaveBeenCalledWith(
        'The report was stored, but the item could not be closed. Accept it again.'
      )
    )
    expect(api.mutate).toHaveBeenCalled()
  })

  it('offers no actions once reviewed', () => {
    api.detail = { ...api.detail!, status: 'accepted' }
    render(<HeldResultSheet id="q1" onClose={vi.fn()} onChanged={vi.fn()} />)
    expect(screen.queryByRole('button', { name: 'Accept' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Discard' })).toBeNull()
  })
})
