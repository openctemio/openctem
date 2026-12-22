/**
 * Ticketing lists each connection with its field mapping: one line saying
 * where the mapping stands, and one Field mapping button. One mapping opens
 * it, several open a menu with New mapping last, none opens the create
 * dialog with the site and default project filled in.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'

const perm = vi.hoisted(() => ({ manage: true }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => perm.manage }),
}))
vi.mock('@/components/link', () => ({
  default: ({ children, href, ...rest }: { children: ReactNode; href: string }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
const dialog = vi.hoisted(() => vi.fn())
vi.mock('../components/create-mapping-dialog', () => ({
  CreateMappingDialog: (props: Record<string, unknown>) => {
    dialog(props)
    return <div data-testid="create-dialog" />
  },
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

import { FieldMappingButton } from '../components/field-mapping-button'
import { MappingSummary } from '../lib/connection-mapping'
import { readAllPages } from '@/lib/read-all-pages'
import type { MappingProfile } from '../types/ticket-mapping.types'

const base: MappingProfile = {
  id: 'm1',
  integration_id: 'i1',
  object_kind: 'finding',
  project_id: 'p',
  project_key: 'PAY',
  issue_type_id: '1',
  issue_type: 'Finding',
  name: 'Payments findings',
  published_version: 2,
  draft_version: 0,
  dry_run: false,
  drifted: false,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
}
const mk = (over: Partial<MappingProfile>): MappingProfile => ({ ...base, ...over })
const integration = (over: Record<string, unknown> = {}) =>
  ({
    id: 'i1',
    name: 'Northwind Jira',
    provider: 'jira',
    category: 'ticketing',
    status: 'connected',
    config: { ticketing: { project_key: 'PAY' } },
    ...over,
  }) as never

describe('MappingSummary', () => {
  const text = (profiles: MappingProfile[]) => {
    const { container } = render(<MappingSummary profiles={profiles} />)
    return container.textContent
  }

  it('says None yet without a mapping', () => {
    expect(text([])).toBe('None yet')
  })

  it('names the kind and the version in use', () => {
    expect(text([mk({})])).toBe('Findings, version 2 in use')
  })

  it('says not published for a draft that was never published', () => {
    expect(text([mk({ published_version: 0, draft_version: 1 })])).toBe('Findings, not published')
  })

  it('counts mappings and the ones not published', () => {
    expect(
      text([
        mk({ id: 'a' }),
        mk({ id: 'b', published_version: 0, draft_version: 1 }),
        mk({ id: 'c', object_kind: 'task' }),
      ])
    ).toBe('3 mappings, 1 not published')
  })

  it('says Jira changed when a mapping drifted', () => {
    expect(text([mk({ drifted: true })])).toContain('Jira changed')
  })
})

describe('FieldMappingButton', () => {
  it('opens the mapping when there is one', () => {
    perm.manage = true
    render(<FieldMappingButton integration={integration()} profiles={[mk({})]} />)
    const link = screen.getByRole('link', { name: 'Field mapping' })
    expect(link.getAttribute('href')).toBe('/settings/integrations/ticketing/mappings/m1')
  })

  it('opens a menu when there are several, New mapping last', async () => {
    perm.manage = true
    const user = userEvent.setup()
    render(
      <FieldMappingButton
        integration={integration()}
        profiles={[mk({ id: 'a', name: 'Alpha' }), mk({ id: 'b', name: 'Beta' })]}
      />
    )
    await user.click(screen.getByRole('button', { name: 'Field mapping' }))
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual(['Alpha', 'Beta', 'New mapping'])
  })

  it('a Reader sees the mappings but no New mapping', async () => {
    perm.manage = false
    const user = userEvent.setup()
    render(
      <FieldMappingButton
        integration={integration()}
        profiles={[mk({ id: 'a', name: 'Alpha' }), mk({ id: 'b', name: 'Beta' })]}
      />
    )
    await user.click(screen.getByRole('button', { name: 'Field mapping' }))
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual(['Alpha', 'Beta'])
  })

  it('with none, a Manager opens the create dialog with site and project filled in', async () => {
    perm.manage = true
    dialog.mockClear()
    const user = userEvent.setup()
    render(<FieldMappingButton integration={integration()} profiles={[]} />)
    await user.click(screen.getByRole('button', { name: 'Field mapping' }))
    expect(screen.getByTestId('create-dialog')).toBeInTheDocument()
    const props = dialog.mock.calls.at(-1)![0] as {
      initial: { integrationId: string; projectKey: string }
      lockSite: boolean
    }
    expect(props.initial.integrationId).toBe('i1')
    expect(props.initial.projectKey).toBe('PAY')
    expect(props.lockSite).toBe(true)
  })

  it('with none, a Reader gets no button', () => {
    perm.manage = false
    const { container } = render(<FieldMappingButton integration={integration()} profiles={[]} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('with none, a connection that is not connected gets no button (the dialog would be a dead end)', () => {
    perm.manage = true
    for (const status of ['pending', 'disconnected', 'error']) {
      const { container, unmount } = render(
        <FieldMappingButton integration={integration({ status })} profiles={[]} />
      )
      expect(container).toBeEmptyDOMElement()
      unmount()
    }
  })

  it('stays when the connection is disconnected, pending or failing', () => {
    perm.manage = false
    for (const status of ['disconnected', 'pending', 'error']) {
      const { unmount } = render(
        <FieldMappingButton integration={integration({ status })} profiles={[mk({})]} />
      )
      expect(screen.getByRole('link', { name: 'Field mapping' })).toBeInTheDocument()
      unmount()
    }
  })

  it('marks a mapping for a project no ticket goes to as Not used', async () => {
    perm.manage = true
    const user = userEvent.setup()
    render(
      <FieldMappingButton
        integration={integration({
          config: { ticketing: { project_key: 'PAY', routing: [{ project_key: 'SEC' }] } },
        })}
        profiles={[
          mk({ id: 'a', name: 'Alpha', project_key: 'PAY' }),
          mk({ id: 'b', name: 'Beta', project_key: 'SEC' }),
          mk({ id: 'c', name: 'Gamma', project_key: 'OLD' }),
        ]}
      />
    )
    await user.click(screen.getByRole('button', { name: 'Field mapping' }))
    const menu = await screen.findAllByRole('menuitem')
    const texts = menu.map((i) => i.textContent)
    expect(texts[0]).toBe('Alpha')
    expect(texts[1]).toBe('Beta')
    expect(texts[2]).toContain('Gamma')
    expect(texts[2]).toContain('Not used')
    expect(within(menu[0]).queryByText(/Not used/)).toBeNull()
  })
})

describe('readAllPages', () => {
  it('reads every page, so more than one page of mappings is reachable', async () => {
    const all = Array.from({ length: 230 }, (_, i) => i)
    const fetchPage = vi.fn(async (page: number, perPage: number) => ({
      data: all.slice((page - 1) * perPage, page * perPage),
      total: all.length,
    }))
    const out = await readAllPages(fetchPage, 100)
    expect(out).toHaveLength(230)
    expect(fetchPage).toHaveBeenCalledTimes(3)
  })

  it('stops when a page comes back empty', async () => {
    const fetchPage = vi.fn(async () => ({ data: [] as number[], total: 500 }))
    expect(await readAllPages(fetchPage, 100)).toEqual([])
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
})
