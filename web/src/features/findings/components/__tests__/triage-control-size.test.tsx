/**
 * The finding drawer's header row (Status, Severity, Assign) is one set of
 * controls: all three are the kit's small button with no height or text size
 * of their own. Before, Status and Severity drew 12 px text beside Assign's
 * 14 px. A table cell asks for the compact chip by name.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { StatusSelect } from '../status-select'
import { SeveritySelect } from '../severity-select'
import { AssigneeSelect } from '../assignee-select'

vi.mock('../../api/use-finding-transitions', () => ({
  findingTransitionsKey: (id: string) => `/api/v1/findings/${id}/transitions`,
  useFindingTransitions: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('../../api/use-finding-lifecycles', () => ({
  useSubStatusCatalog: () => new Map(),
  subStatusName: (s: { name: string }) => s.name,
}))
vi.mock('../../api/use-assignable-members', () => ({
  useAssignableMembers: () => ({ members: [], isLoading: false }),
}))
vi.mock('@/features/organization/api/use-members', () => ({
  useMembers: () => ({ members: [], total: 0, isLoading: false }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-1' } }),
}))

beforeEach(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  )
})

/** A height, a minimum height or a text size the caller added to the kit button. */
const OWN_SIZE = /(^|\s)(h-\d|h-\[|min-h-|text-(xs|sm|\[))/

function header() {
  render(
    <div>
      <StatusSelect findingId="f-1" value="in_progress" onChange={vi.fn()} />
      <SeveritySelect value="high" onChange={vi.fn()} cvss={7.8} />
      <AssigneeSelect findingId="f-1" value={null} onChange={vi.fn()} />
    </div>
  )
  return screen.getAllByRole('button')
}

describe('triage controls in one row', () => {
  it('are all the kit small button, with no size of their own', () => {
    const buttons = header()
    expect(buttons).toHaveLength(3)
    for (const b of buttons) {
      expect(b).toHaveAttribute('data-size', 'sm')
      expect(b.className).not.toMatch(OWN_SIZE)
    }
  })

  it('show the CVSS score at the label size, not under 12 px', () => {
    header()
    const score = screen.getByText('CVSS 7.8')
    expect(score.className).toContain('text-meta')
    expect(score.className).not.toMatch(/text-\[\d+px\]/)
  })

  it('keep the compact chip for a table cell', () => {
    render(<StatusSelect findingId="f-1" value="new" onChange={vi.fn()} size="compact" />)
    const b = screen.getByRole('button')
    expect(b).toHaveAttribute('data-size', 'sm')
    expect(b.className).toMatch(/(^|\s)text-xs(\s|$)/)
  })
})
