/**
 * The problems list is never older than the field list: a suggestion (or any
 * edit) re-runs the check on the spec on screen, and the field mapper gets
 * the field states from that same check. Regression for a required field
 * shown as mapped while the check still said it had no mapping.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import type { FieldState, MappingRow, MappingSpec } from '../types/ticket-mapping.types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const severityRow: MappingRow = {
  id: 'suggest-customfield_10039',
  source: { kind: 'attr', attr: 'finding.severity' },
  target: { field_id: 'customfield_10039', name: 'Severity', schema: { type: 'option' } },
  direction: 'out',
  sync: 'always',
  transform: { kind: 'value_map', map: { critical: 'Critical' } },
  suggested: true,
}

const api = vi.hoisted(() => ({
  verify: vi.fn(),
  suggest: vi.fn(),
  states: [] as unknown[],
  cache: undefined as unknown,
  result(): unknown {
    api.cache ??= {
      data: {
        profile: {
          id: 'mp1',
          integration_id: 'i1',
          object_kind: 'finding',
          project_id: 'p',
          project_key: 'CTEM',
          issue_type_id: '1',
          issue_type: 'Finding',
          name: 'CTEM findings',
          published_version: 0,
          draft_version: 1,
          dry_run: true,
          drifted: false,
          created_at: '',
          updated_at: '',
        },
        draft: { version: 1, spec: { minimization: 'summary', fields: [] } },
      },
      error: undefined,
      isLoading: false,
      mutate: async () => undefined,
    }
    return api.cache
  },
}))

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: ReactNode }) => <main>{children}</main>,
  useBreadcrumbTitle: () => undefined,
}))
vi.mock('@/components/link', () => ({
  default: ({ children, href }: { children: ReactNode; href: string }) => (
    <a href={href}>{children}</a>
  ),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('../components/field-mapper', () => ({
  FieldMapper: ({
    onSuggest,
    fieldStates,
  }: {
    onSuggest?: () => void
    fieldStates?: FieldState[]
  }) => (
    <div>
      <button type="button" onClick={onSuggest}>
        Suggest rows
      </button>
      <ul aria-label="states">
        {(fieldStates ?? []).map((s) => (
          <li key={s.field_id}>{`${s.name}: ${s.state}`}</li>
        ))}
      </ul>
    </div>
  ),
  MappingSettingsBar: () => null,
}))
vi.mock('../components/workflow-mapper', () => ({ WorkflowMapper: () => null }))
vi.mock('../components/mapping-preview', () => ({ MappingPreview: () => null }))
vi.mock('../components/mapping-history', () => ({ MappingHistory: () => null }))
vi.mock('../api/use-ticket-mapping-api', () => ({
  invalidateMappings: vi.fn(async () => undefined),
  useMappingCatalog: () => ({ data: { attributes: [] } }),
  useProjectMeta: () => ({ data: undefined, isLoading: false, mutate: vi.fn() }),
  useMappingProfile: () => api.result(),
  mappingApi: {
    verify: (...a: unknown[]) => api.verify(...a),
    suggest: (...a: unknown[]) => api.suggest(...a),
    exportUrl: () => '',
  },
}))

import { MappingEditor } from '../components/mapping-editor'

/** The server's answer for a spec: Severity needs you until a row writes it. */
function check(_id: string, _v: number, spec?: MappingSpec) {
  const mapped = !!spec?.fields.some((r) => r.target.field_id === 'customfield_10039')
  return Promise.resolve({
    issues: mapped
      ? []
      : [
          {
            severity: 'error',
            code: 'required_unmapped',
            field_id: 'customfield_10039',
            message: 'required field "Severity" has no mapping',
            params: { name: 'Severity' },
          },
        ],
    field_states: [
      {
        field_id: 'customfield_10039',
        name: 'Severity',
        required: true,
        state: mapped ? 'mapped' : 'needs_you',
      },
    ],
  })
}

describe('MappingEditor check', () => {
  beforeEach(() => {
    api.verify.mockReset().mockImplementation(check)
    api.suggest.mockReset().mockResolvedValue({ rows: [severityRow], spec: {}, notes: [] })
  })

  it('says the check failed instead of "No problems found", and checks again', async () => {
    api.verify.mockRejectedValueOnce(new Error('Jira answered 502'))
    const user = userEvent.setup()
    render(<MappingEditor id="mp1" />)
    expect(await screen.findByText(/Could not check against the Jira project/)).toBeInTheDocument()
    expect(screen.queryByText(/No problems found/)).toBeNull()

    await user.click(screen.getByRole('button', { name: 'Check again' }))
    expect(await screen.findByRole('heading', { name: '1 field needs you' })).toBeInTheDocument()
    expect(screen.queryByText(/Could not check against/)).toBeNull()
  })

  it('keeps the problems of an earlier check listed when a later one fails', async () => {
    const problem = {
      severity: 'error' as const,
      code: 'unknown_option',
      message: 'value "Blocker" is not an option',
    }
    api.verify.mockResolvedValueOnce({ issues: [problem], field_states: [] })
    const user = userEvent.setup()
    render(<MappingEditor id="mp1" />)
    const before = (await screen.findByRole('list', { name: 'Problems' })).textContent
    api.verify.mockRejectedValue(new Error('Jira answered 502'))
    await user.click(screen.getByRole('button', { name: 'Suggest rows' }))
    expect(await screen.findByText(/The problems below are from before/)).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Problems' })).toHaveTextContent(before!)
    expect(screen.queryByText(/No problems found/)).toBeNull()
  })

  it('claims nothing while the first check runs', async () => {
    api.verify.mockReturnValue(new Promise(() => {}))
    render(<MappingEditor id="mp1" />)
    expect(await screen.findByText(/Checking against the Jira project/)).toBeInTheDocument()
    expect(screen.queryByText(/No problems found/)).toBeNull()
  })

  it('re-checks the spec on screen after a suggestion: list and problems agree', async () => {
    const user = userEvent.setup()
    render(<MappingEditor id="mp1" />)
    expect(await screen.findByText('Severity: needs_you')).toBeInTheDocument()
    expect(await screen.findByRole('heading', { name: '1 field needs you' })).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Suggest rows' }))

    expect(await screen.findByText('Severity: mapped')).toBeInTheDocument()
    await waitFor(() =>
      expect(screen.queryByRole('heading', { name: /needs? you/ })).not.toBeInTheDocument()
    )
    // The last check carried the unsaved spec with the suggested row.
    const last = api.verify.mock.calls.at(-1) as [string, number, MappingSpec]
    expect(last[2].fields.map((r) => r.id)).toContain(severityRow.id)
  })
})
