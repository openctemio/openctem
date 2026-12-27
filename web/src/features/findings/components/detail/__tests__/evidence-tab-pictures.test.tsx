import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { FindingDetail } from '../../../types'

let uploads: { data?: unknown[] } | undefined

vi.mock('../../../api/use-finding-evidence-items', () => ({
  useFindingEvidenceItems: () => ({ data: { data: [] } }),
}))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingValidationEvidenceApi: () => ({ data: { evidence: [] }, isLoading: false }),
}))
vi.mock('../../../api/use-finding-attachments', () => ({
  useFindingAttachments: () => ({ data: uploads, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: [] }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('../validation-evidence-panel', () => ({ ValidationEvidencePanel: () => null }))
vi.mock('../compliance-mapping-card', () => ({ ComplianceMappingCard: () => null }))
vi.mock('../manual-evidence-notes', () => ({ ManualEvidenceNotesSection: () => null }))
vi.mock('../finding-evidence-items', () => ({ FindingEvidenceItems: () => null }))

const { EvidenceTab } = await import('../evidence-tab')

const file = (over: Record<string, unknown> = {}) => ({
  id: 'a1',
  filename: 'login-page.png',
  content_type: 'image/png',
  size: 2048,
  url: '/api/v1/attachments/a1',
  ...over,
})

const renderTab = () => {
  const f = {
    id: 'f1',
    title: 'x',
    description: '',
    severity: 'high',
    status: 'new',
    // Uploaded evidence as its own block: the other sources list their files
    // with their notes (evidence-editor.test.tsx).
    source: 'pentest',
    assets: [],
    evidence: [],
  } as unknown as FindingDetail
  return render(<EvidenceTab evidence={f.evidence} finding={f} />)
}

// next/image sets `src` again when it watches for load errors, which leaves the
// attribute absolute: compare the address the browser would load, origin too.
const attachmentAddress = `${window.location.origin}/api/v1/attachments/a1`
const address = (img: HTMLElement) => (img as HTMLImageElement).src

const openButton = () => screen.getByRole('button', { name: 'Open login-page.png large' })

describe('Evidence tab: uploaded pictures', () => {
  beforeEach(() => {
    uploads = { data: [file()] }
  })

  it('shows the picture from the attachment route with the file name as alt text', () => {
    renderTab()
    const img = within(openButton()).getByRole('img', { name: 'login-page.png' })
    expect(address(img)).toBe(attachmentAddress)
  })

  it('opens large in the page, keeps new tab and download, and gives focus back on Escape', async () => {
    const user = userEvent.setup()
    renderTab()
    await user.click(openButton())

    const dialog = await screen.findByRole('dialog')
    expect(address(within(dialog).getByRole('img', { name: 'login-page.png' }))).toBe(
      attachmentAddress
    )
    const tab = within(dialog).getByRole('link', { name: 'Open in new tab' })
    expect(tab).toHaveAttribute('href', '/api/v1/attachments/a1')
    expect(tab).toHaveAttribute('target', '_blank')
    const download = within(dialog).getByRole('link', { name: 'Download' })
    expect(download).toHaveAttribute('href', '/api/v1/attachments/a1')
    expect(download).toHaveAttribute('download', 'login-page.png')

    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(openButton()).toHaveFocus())
  })

  it('says so in plain words when the picture cannot be loaded, in the same box', async () => {
    const user = userEvent.setup()
    renderTab()
    const button = openButton()
    fireEvent.error(within(button).getByRole('img'))
    expect(within(button).getByText('This picture could not be loaded.')).toBeInTheDocument()
    expect(button.className).toContain('aspect-video')

    await user.click(button)
    const dialog = await screen.findByRole('dialog')
    fireEvent.error(within(dialog).getByRole('img'))
    expect(within(dialog).getByText('This picture could not be loaded.')).toBeInTheDocument()
  })

  it.each([
    'https://images.example.com/a.png',
    '//images.example.com/a.png',
    'data:image/png;base64,AAAA',
    '/api/v1/users',
  ])('loads nothing from an address outside the attachment route: %s', (url) => {
    uploads = { data: [file({ url })] }
    renderTab()
    expect(screen.queryByRole('img', { name: 'login-page.png' })).toBeNull()
    expect(screen.getByText('This picture could not be loaded.')).toBeInTheDocument()
  })

  it('lists a picture type the route does not serve inline as a file', () => {
    uploads = { data: [file({ filename: 'drawing.svg', content_type: 'image/svg+xml' })] }
    renderTab()
    expect(screen.queryByRole('img', { name: 'drawing.svg' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Open drawing.svg large' })).toBeNull()
    expect(screen.getByText('drawing.svg')).toBeInTheDocument()
  })

  it('shows nothing about pictures when the list gives none (no right to read them)', () => {
    uploads = undefined
    renderTab()
    expect(screen.queryByRole('img')).toBeNull()
    expect(screen.queryByText('Uploaded evidence')).toBeNull()
    expect(screen.queryByText('This picture could not be loaded.')).toBeNull()
  })
})
