/** Which findings the Evidence tab lets take files, and where evidence sits. */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

vi.mock('../../../api/use-finding-evidence-items', () => ({
  useFindingEvidenceItems: () => ({ data: { data: [] } }),
}))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingValidationEvidenceApi: () => ({ data: { evidence: [] }, isLoading: false }),
}))
vi.mock('../../../api/use-finding-attachments', () => ({
  useFindingAttachments: () => ({ data: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: [] }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('../validation-evidence-panel', () => ({ ValidationEvidencePanel: () => null }))
vi.mock('../compliance-mapping-card', () => ({
  ComplianceMappingCard: () => <div data-testid="compliance" />,
}))
vi.mock('../manual-evidence-notes', () => ({
  ManualEvidenceNotesSection: (p: { takesFiles: boolean }) => (
    <div data-testid="evidence">{p.takesFiles ? 'files' : 'no files'}</div>
  ),
}))
vi.mock('../finding-evidence-items', () => ({ FindingEvidenceItems: () => null }))

const { EvidenceTab } = await import('../evidence-tab')

const renderTab = (source: string) => {
  const f = { id: 'f1', title: 'x', source, assets: [], evidence: [] } as unknown as FindingDetail
  return render(<EvidenceTab evidence={f.evidence} finding={f} />)
}

describe('Evidence tab: the editor', () => {
  it.each(['manual', 'bug_bounty', 'red_team'])('takes files on a %s finding', (source) => {
    renderTab(source)
    expect(screen.getByTestId('evidence')).toHaveTextContent('files')
    expect(screen.getByTestId('evidence')).not.toHaveTextContent('no files')
  })

  it('takes no files on a scanner finding', () => {
    renderTab('sast')
    expect(screen.getByTestId('evidence')).toHaveTextContent('no files')
  })

  it('is not there on a pentest finding', () => {
    renderTab('pentest')
    expect(screen.queryByTestId('evidence')).toBeNull()
  })

  it('puts evidence first and compliance after it', () => {
    renderTab('manual')
    const after = screen
      .getByTestId('evidence')
      .compareDocumentPosition(screen.getByTestId('compliance'))
    expect(after & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
})
