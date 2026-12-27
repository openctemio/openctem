import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { FindingDetail } from '../../../types'

const retry = vi.fn()
const held = new Set<string>()

vi.mock('../../../api/use-finding-evidence-items', () => ({
  useFindingEvidenceItems: () => ({ data: { data: [] } }),
}))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingValidationEvidenceApi: () => ({ data: { evidence: [] }, isLoading: false }),
}))
vi.mock('../../../api/use-finding-attachments', () => ({
  useFindingAttachments: () => ({ data: undefined, isLoading: false, mutate: retry }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: [] }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => held.has(p) }),
}))
vi.mock('../validation-evidence-panel', () => ({ ValidationEvidencePanel: () => null }))
vi.mock('../compliance-mapping-card', () => ({ ComplianceMappingCard: () => null }))
vi.mock('../manual-evidence-notes', () => ({ ManualEvidenceNotesSection: () => null }))
vi.mock('../finding-evidence-items', () => ({ FindingEvidenceItems: () => null }))
// The control the pentest finding uses; only what the tab passes to it matters.
vi.mock('@/features/pentest/components/attachment-upload', () => ({
  AttachmentUpload: (p: {
    contextType: string
    contextId: string
    onUploaded: () => void
    onDeleted: () => void
  }) => (
    <div data-testid="upload">
      {p.contextType}:{p.contextId}
      <button onClick={p.onUploaded}>uploaded</button>
      <button onClick={p.onDeleted}>deleted</button>
    </div>
  ),
}))

const { EvidenceTab } = await import('../evidence-tab')

const renderTab = (source: string) => {
  const f = { id: 'f1', title: 'x', source, assets: [], evidence: [] } as unknown as FindingDetail
  return render(<EvidenceTab evidence={f.evidence} finding={f} />)
}

describe('Evidence tab: adding files', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    held.clear()
  })

  it.each(['manual', 'bug_bounty', 'red_team'])(
    'offers the upload control on a %s finding to whoever may edit it',
    async (source) => {
      held.add('findings:write')
      renderTab(source)
      expect(screen.getByTestId('upload')).toHaveTextContent('finding:f1')
      await userEvent.click(screen.getByText('uploaded'))
      await userEvent.click(screen.getByText('deleted'))
      expect(retry).toHaveBeenCalledTimes(2)
    }
  )

  it.each(['manual', 'bug_bounty', 'red_team'])(
    'offers nothing on a %s finding to a reader',
    (source) => {
      held.add('findings:read')
      renderTab(source)
      expect(screen.queryByTestId('upload')).toBeNull()
    }
  )

  it.each(['pentest', 'sast'])('offers nothing here on a %s finding', (source) => {
    held.add('findings:write')
    renderTab(source)
    expect(screen.queryByTestId('upload')).toBeNull()
  })
})
