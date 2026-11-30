import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

let toolItems: unknown[] = []
let validation: unknown[] = []
let validationLoading = false
let uploads: { data?: unknown[] } | undefined
let uploadsError: unknown
const retry = vi.fn()

vi.mock('../../../api/use-finding-evidence-items', () => ({
  useFindingEvidenceItems: () => ({ data: { data: toolItems } }),
}))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingValidationEvidenceApi: () => ({
    data: { evidence: validation },
    isLoading: validationLoading,
  }),
}))
vi.mock('../../../api/use-finding-attachments', () => ({
  useFindingAttachments: () => ({
    data: uploads,
    error: uploadsError,
    isLoading: false,
    mutate: retry,
  }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: [] }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('../validation-evidence-panel', () => ({
  ValidationEvidencePanel: () => <div data-testid="validation-panel" />,
}))
vi.mock('../compliance-mapping-card', () => ({
  ComplianceMappingCard: () => <div data-testid="compliance-card" />,
}))
vi.mock('../manual-evidence-notes', () => ({ ManualEvidenceNotesSection: () => null }))
vi.mock('../finding-evidence-items', () => ({ FindingEvidenceItems: () => null }))

const { EvidenceTab } = await import('../evidence-tab')

function finding(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 'f1',
    title: 'x',
    description: '',
    severity: 'high',
    status: 'new',
    source: 'sast',
    assets: [],
    evidence: [],
    filePath: 'src/db.js',
    startLine: 20,
    ...over,
  } as unknown as FindingDetail
}

const renderTab = (f: FindingDetail) => render(<EvidenceTab evidence={f.evidence} finding={f} />)

describe('Evidence tab code', () => {
  beforeEach(() => {
    toolItems = []
    validation = []
    validationLoading = false
    uploads = undefined
    uploadsError = undefined
  })

  it('shows a snippet-only finding with its own line numbers', () => {
    renderTab(finding({ snippet: 'db.query(q)\ndb.close()', endLine: 21 }))
    expect(screen.getAllByTestId('code-context')).toHaveLength(1)
    const rows = document.querySelectorAll('[data-line]')
    expect([...rows].map((r) => r.getAttribute('data-line'))).toEqual(['20', '21'])
    expect(document.body.textContent).toContain('db.query(q)')
  })

  it('shows the context once, with only the flagged row tinted', () => {
    const ctx = ['a', 'b', 'const x = 1', 'c', 'd'].join('\n')
    renderTab(finding({ snippet: 'const x = 1', contextSnippet: ctx, contextStartLine: 18 }))
    expect(screen.getAllByTestId('code-context')).toHaveLength(1)
    const rows = [...document.querySelectorAll('[data-line]')]
    expect(rows.map((r) => r.getAttribute('data-line'))).toEqual(['18', '19', '20', '21', '22'])
    expect(
      rows.filter((r) => r.getAttribute('data-flagged')).map((r) => r.getAttribute('data-line'))
    ).toEqual(['20'])
    expect(document.body.textContent?.match(/const x = 1/g)).toHaveLength(1)
  })

  it('shows only path:line when there is no code', () => {
    renderTab(finding())
    expect(screen.queryByTestId('code-context')).toBeNull()
    expect(screen.getByText('src/db.js')).toBeInTheDocument()
  })
})
