import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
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
vi.mock('../manual-evidence-notes', () => ({
  ManualEvidenceNotesSection: () => <div data-testid="evidence-notes" />,
}))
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
    ...over,
  } as unknown as FindingDetail
}

const renderTab = (f = finding()) => render(<EvidenceTab evidence={f.evidence} finding={f} />)

describe('Evidence tab sources', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    toolItems = []
    validation = []
    validationLoading = false
    uploads = undefined
    uploadsError = undefined
  })

  it('shows the empty state when every source is empty, still with the validation and compliance blocks', () => {
    // The other sources show their editor in its place.
    renderTab(finding({ source: 'pentest' }))
    expect(screen.getByText('No evidence')).toBeInTheDocument()
    expect(screen.getByTestId('validation-panel')).toBeInTheDocument()
    expect(screen.getByTestId('compliance-card')).toBeInTheDocument()
  })

  it('shows validation results instead of the empty state when they are the only evidence', () => {
    validation = [{ id: 'v1' }]
    renderTab()
    expect(screen.queryByText('No evidence')).toBeNull()
    expect(screen.getByTestId('validation-panel')).toBeInTheDocument()
    expect(screen.getByTestId('compliance-card')).toBeInTheDocument()
  })

  it('does not flash the empty state while validation results load', () => {
    validationLoading = true
    renderTab()
    expect(screen.queryByText('No evidence')).toBeNull()
  })

  it('asks for evidence notes, except on a pentest finding where the API refuses them', () => {
    const { unmount } = renderTab()
    expect(screen.getByTestId('evidence-notes')).toBeInTheDocument()
    unmount()
    renderTab(finding({ source: 'pentest' }))
    expect(screen.queryByTestId('evidence-notes')).toBeNull()
  })

  it('shows an error row with Retry when the uploaded files fail to load', async () => {
    uploadsError = new Error('boom')
    renderTab(finding({ source: 'pentest' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load the uploaded files')
    expect(screen.queryByText('No evidence')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(retry).toHaveBeenCalled()
  })
})

describe('Evidence tab sections (D5: flat, one style)', () => {
  it('draws each kind of evidence as a flat titled block, sentence case, count beside it', () => {
    toolItems = [{ id: 'e1' }, { id: 'e2' }]
    const { container } = renderTab(finding({ filePath: 'src/app/main.go', startLine: 12 }))
    const blocks = [...container.querySelectorAll('[data-slot="detail-section-block"]')]
    expect(blocks.length).toBeGreaterThanOrEqual(2)
    // No framed cards, no separators of its own, no h3 headings mixed in.
    expect(container.querySelector('[data-slot="card"]')).toBeNull()
    expect(container.querySelector('[data-slot="separator"], [role="separator"]')).toBeNull()
    expect(container.querySelector('h3')).toBeNull()
    expect(screen.getByRole('heading', { name: /^Affected code$/ })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /^Tool evidence/ })).toBeInTheDocument()
  })
})
