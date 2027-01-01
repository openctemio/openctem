/**
 * The scope strip: a count that could not be read, or that the answer left
 * out, says "Not measured" on its tile; it is never blank for good and never 0.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

const api = vi.hoisted(() => ({ get: vi.fn() }))
const mode = vi.hoisted(() => ({ entriesNeedApproval: false }))
vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('@/features/scope', () => ({
  ScopeEntryDialog: () => null,
  useScopeAddMode: () => ({
    settings: undefined,
    entriesNeedApproval: mode.entriesNeedApproval,
    isRequest: false,
    canAdd: true,
  }),
}))
vi.mock('@/features/scope/components/scope-exclusions-table', () => ({
  ScopeExclusionsTable: () => null,
}))
vi.mock('@/features/scope/components/scope-exclusion-dialog', () => ({
  ScopeExclusionDialog: () => null,
}))
vi.mock('@/features/scope/components/scope-check-tool', () => ({ ScopeCheckTool: () => null }))
vi.mock('@/features/scope/components/scope-change-chip', () => ({ ScopeChangeChip: () => null }))
vi.mock('@/features/shared', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/shared')>()),
  GatedSectionTabs: () => null,
  PageHeader: () => null,
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

import ScopePage from '../page'

type Answer = unknown | Error
let exclusions: Answer
beforeEach(() => {
  mode.entriesNeedApproval = false
  window.history.replaceState(null, '', '/scope?view=out')
  api.get.mockReset().mockImplementation(async (url: string) => {
    if (url.includes('/scope/exclusions')) {
      if (exclusions instanceof Error) throw exclusions
      return exclusions
    }
    if (url.includes('/scope/targets')) return { data: [], total: 5, status_counts: { active: 5 } }
    return {}
  })
})

const show = () =>
  render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <ScopePage />
    </SWRConfig>
  )
const tile = (name: RegExp) => screen.getByRole('button', { name })

describe('the count of what is out of scope', () => {
  it('is the number of exclusions, whatever their status', async () => {
    exclusions = { data: [], total: 2, status_counts: { active: 1, inactive: 1 } }
    show()
    await waitFor(() => expect(tile(/^Out of scope/)).toHaveTextContent('2'))
  })

  it.each([
    ['could not be read', new Error('unavailable')],
    ['is missing in the answer', { data: [], total: 2 }],
  ])('says so when it %s', async (_why, answer) => {
    exclusions = answer
    show()
    await waitFor(() => expect(tile(/^Out of scope/)).toHaveTextContent('Not measured'))
    expect(tile(/^In scope/)).toHaveTextContent('5')
  })
})

describe('the count of what waits for approval', () => {
  it('is blank until both counts are read, not 0', async () => {
    mode.entriesNeedApproval = true
    let answer: (v: unknown) => void = () => undefined
    exclusions = new Promise((resolve) => (answer = resolve))
    show()
    await waitFor(() => expect(tile(/^In scope/)).toHaveTextContent('5'))
    expect(tile(/^Waiting/)).not.toHaveTextContent('0')
    answer({ data: [], total: 3, status_counts: { active: 1, pending: 2 } })
    await waitFor(() => expect(tile(/^Waiting/)).toHaveTextContent('2'))
  })

  it('says so when a count could not be read', async () => {
    mode.entriesNeedApproval = true
    exclusions = new Error('unavailable')
    show()
    await waitFor(() => expect(tile(/^Waiting/)).toHaveTextContent('Not measured'))
  })
})

describe('a reader limited to part of the organization', () => {
  it('is told the inventory figures are their part', async () => {
    exclusions = { data: [], total: 0, status_counts: {} }
    api.get.mockImplementation(async (url: string) => {
      if (url.includes('/scope/stats'))
        return { scoped: true, inventory_in_scope: 1, inventory_not_covered: 0 }
      if (url.includes('/scope/exclusions')) return exclusions
      return { data: [], total: 5, status_counts: { active: 5 } }
    })
    show()
    await waitFor(() =>
      expect(tile(/^In scope/)).toHaveTextContent('Covers 1 known asset in your part')
    )
  })
})
