/**
 * Detection rules: the platform's packs and the organization's own rules are
 * each the shared DataTable; each own rule's Edit and Delete are in its row
 * menu, disabled with the reason for a reader without the write permission.
 */
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

const state = { canWrite: true, empty: false }
const rule = (over: Record<string, unknown>) => ({
  id: 'r1',
  kind: 'web-fingerprints',
  rule_id: 'acme-portal',
  name: 'Example portal',
  enabled: true,
  version: 3,
  sha256: 'x',
  rule: { id: 'acme-portal', name: 'Example portal', matchers: [] },
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
  ...over,
})
vi.mock('../../api/use-content-rules', () => ({
  useContentRules: () => ({
    data: {
      items: state.empty
        ? []
        : [rule({}), rule({ id: 'r2', name: ' ', rule_id: 'internal-key', kind: 'secret-rules' })],
      platform: state.empty
        ? []
        : [
            {
              kind: 'web-fingerprints',
              pack: 'Web technologies',
              version: '2026.12.01',
              digest: 'sha256:0123456789abcdef0123',
              rules: 1520,
            },
          ],
      limit: 50,
    },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  deleteContentRule: vi.fn(),
  invalidateContentRules: vi.fn(),
  updateContentRule: vi.fn(),
}))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: (p: string) => p === 'read' || state.canWrite }),
  Permission: { ContentPacksRead: 'read', ContentPacksWrite: 'write' },
}))
vi.mock('../content-rule-dialog', () => ({ ContentRuleDialog: () => null }))

import { ContentRulesPanel } from '../content-rules-panel'

async function openMenu(name: string) {
  await userEvent.click(screen.getAllByRole('button', { name: `Actions for ${name}` })[0])
  return screen.findByRole('menu')
}

describe('ContentRulesPanel', () => {
  it('lists the platform packs and the own rules in two shared tables', () => {
    state.canWrite = true
    state.empty = false
    render(<ContentRulesPanel />)
    const [packs, own] = screen.getAllByRole('table')
    expect(within(packs).getAllByText('Web technologies').length).toBeGreaterThan(0)
    expect(within(packs).getByText('1,520')).toBeTruthy()
    expect(within(packs).getByText('0123456789ab')).toBeTruthy()
    expect(within(own).getAllByText('Example portal').length).toBeGreaterThan(0)
    expect(within(own).getByText('Untitled rule')).toBeTruthy()
    expect(within(own).getByText('Sensitive data')).toBeTruthy()
  })

  it('offers Edit and Delete in the row menu, Delete asking first', async () => {
    state.canWrite = true
    state.empty = false
    render(<ContentRulesPanel />)
    const menu = await openMenu('Example portal')
    await userEvent.click(within(menu).getByRole('menuitem', { name: /Delete/ }))
    expect(await screen.findByRole('alertdialog')).toBeTruthy()
  })

  it('keeps Edit and Delete visible but disabled without the write permission', async () => {
    state.canWrite = false
    state.empty = false
    render(<ContentRulesPanel />)
    const menu = await openMenu('Example portal')
    for (const name of [/Edit/, /Delete/])
      expect(within(menu).getByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true')
  })

  it('says when a search matches nothing', async () => {
    state.canWrite = true
    state.empty = false
    render(<ContentRulesPanel />)
    await userEvent.type(
      screen.getByRole('searchbox', { name: 'Search your detection rules' }),
      'zzz'
    )
    expect(await screen.findByText('No rules match this search')).toBeTruthy()
  })

  it('shows both empty states for an organization with nothing yet', () => {
    state.canWrite = true
    state.empty = true
    render(<ContentRulesPanel />)
    expect(screen.getByText('No platform rule pack is installed yet.')).toBeTruthy()
    expect(screen.getByText('No rules yet')).toBeTruthy()
    expect(screen.queryByRole('searchbox')).toBeNull()
  })
})
