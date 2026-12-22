/**
 * The mappings list: each card is one link to its editor (no nested
 * controls), says Edit, and states in plain words whether it is published.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'

vi.mock('next/navigation', () => ({ useSearchParams: () => null }))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/components/link', () => ({
  default: ({
    children,
    href,
    className,
  }: {
    children: ReactNode
    href: string
    className?: string
  }) => (
    <a href={href} className={className}>
      {children}
    </a>
  ),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('../components/create-mapping-dialog', () => ({ CreateMappingDialog: () => null }))

const base = {
  integration_id: 'i1',
  object_kind: 'finding',
  project_id: 'p',
  project_key: 'SEC',
  issue_type_id: '1',
  issue_type: 'Finding',
  dry_run: false,
  drifted: false,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
}
vi.mock('../api/use-ticket-mapping-api', () => ({
  useMappingProfiles: () => ({
    data: {
      data: [
        { ...base, id: 'm1', name: 'New one', published_version: 0, draft_version: 1 },
        { ...base, id: 'm2', name: 'Live one', published_version: 2, draft_version: 0 },
        { ...base, id: 'm3', name: 'Edited one', published_version: 1, draft_version: 2 },
      ],
    },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
}))

import { MappingListView } from '../components/mapping-list-view'

describe('mapping list cards', () => {
  it('makes each whole card one link to the editor with a visible Edit', () => {
    render(<MappingListView />)
    const card = screen.getByRole('link', { name: /New one/ })
    expect(card).toHaveAttribute('href', '/settings/integrations/ticketing/mappings/m1')
    expect(card).toHaveTextContent('Edit')
    expect(card.className).toContain('focus-visible:ring-2')
    // Nothing interactive inside the link.
    expect(card.querySelectorAll('a, button, input, select, textarea')).toHaveLength(0)
  })

  it('states publication in plain words', () => {
    render(<MappingListView />)
    expect(screen.getByRole('link', { name: /New one/ })).toHaveTextContent('Draft, not published')
    expect(screen.getByRole('link', { name: /Live one/ })).toHaveTextContent('Published v2')
    expect(screen.getByRole('link', { name: /Edited one/ })).toHaveTextContent(
      'Published v1, changes not published'
    )
  })
})
