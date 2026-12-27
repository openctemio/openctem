/** The one editor for a finding's evidence: text, files and a link. */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const addEvidence = vi.fn()
const upload = vi.fn()
const changed = vi.fn()
let canWrite = true
let notes: unknown[] = []

vi.mock('../../../api/use-finding-evidence', async (orig) => ({
  ...(await orig<typeof import('../../../api/use-finding-evidence')>()),
  useFindingEvidenceNotes: () => ({ data: { data: notes }, mutate: vi.fn() }),
  useAddFindingEvidence: () => ({ trigger: addEvidence, isMutating: false }),
  useDeleteFindingEvidence: () => ({ trigger: vi.fn(), isMutating: false }),
}))
vi.mock('@/features/pentest/lib/upload-evidence', async (orig) => ({
  ...(await orig<typeof import('@/features/pentest/lib/upload-evidence')>()),
  uploadEvidence: (...args: unknown[]) => upload(...args),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => canWrite }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { ManualEvidenceNotesSection } from '../manual-evidence-notes'

const png = () => new File(['x'], 'login.png', { type: 'image/png' })
const renderSection = (takesFiles = true, files: never[] = []) =>
  render(
    <ManualEvidenceNotesSection
      findingId="f-1"
      takesFiles={takesFiles}
      files={files}
      onFilesChanged={changed}
    />
  )
const open = () => userEvent.click(screen.getByRole('button', { name: 'Add evidence' }))
const box = () => screen.getByPlaceholderText('What did you see?')
const add = () => userEvent.click(screen.getByRole('button', { name: 'Add' }))
const attach = (file: File) =>
  userEvent.upload(screen.getByTestId('evidence-file-input') as HTMLInputElement, file)

beforeEach(() => {
  vi.clearAllMocks()
  addEvidence.mockResolvedValue({})
  upload.mockResolvedValue({ id: 'a-1' })
  canWrite = true
  notes = []
})

describe('Evidence editor', () => {
  it('is closed until asked for', async () => {
    renderSection()
    expect(screen.queryByRole('textbox')).toBeNull()
    await open()
    expect(box()).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add' })).toBeDisabled()
  })

  it('saves text alone', async () => {
    renderSection()
    await open()
    await userEvent.type(box(), 'The error names the account')
    await add()
    await waitFor(() => expect(screen.queryByRole('textbox')).toBeNull())
    expect(addEvidence).toHaveBeenCalledWith({ description: 'The error names the account' })
    expect(upload).not.toHaveBeenCalled()
  })

  it('saves a file alone, against this finding', async () => {
    renderSection()
    await open()
    await attach(png())
    await add()
    await waitFor(() => expect(changed).toHaveBeenCalled())
    expect(upload).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'login.png' }),
      expect.objectContaining({ contextType: 'finding', contextId: 'f-1' })
    )
    expect(addEvidence).not.toHaveBeenCalled()
  })

  it('saves a link alone', async () => {
    renderSection()
    await open()
    await userEvent.click(screen.getByRole('button', { name: 'Add link' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Link' }), 'https://example.com/a')
    await add()
    await waitFor(() => expect(addEvidence).toHaveBeenCalled())
    expect(addEvidence).toHaveBeenCalledWith({
      description: 'https://example.com/a',
      url: 'https://example.com/a',
    })
  })

  it('takes a pasted picture', async () => {
    renderSection()
    await open()
    fireEvent.paste(box(), { clipboardData: { files: [png()] } })
    expect(screen.getByRole('button', { name: 'Remove login.png' })).toBeInTheDocument()
  })

  it('keeps the file that failed and says so, when the text was saved', async () => {
    upload.mockRejectedValue(new Error('Upload failed (500)'))
    renderSection()
    await open()
    await userEvent.type(box(), 'Seen twice')
    await attach(png())
    await add()
    expect(await screen.findByRole('alert')).toHaveTextContent('login.png')
    expect(screen.getByRole('button', { name: 'Remove login.png' })).toBeInTheDocument()
    // Saved, so a second try does not add it again.
    expect(box()).toHaveValue('')
    upload.mockResolvedValue({ id: 'a-1' })
    await add()
    await waitFor(() => expect(screen.queryByRole('textbox')).toBeNull())
    expect(addEvidence).toHaveBeenCalledTimes(1)
  })

  it('keeps what was typed when the text failed and the file was saved', async () => {
    addEvidence.mockRejectedValue(new Error('no'))
    renderSection()
    await open()
    await userEvent.type(box(), 'Seen twice')
    await attach(png())
    await add()
    expect(await screen.findByRole('alert')).toHaveTextContent('the text')
    expect(box()).toHaveValue('Seen twice')
    expect(screen.queryByRole('button', { name: 'Remove login.png' })).toBeNull()
  })

  it('refuses a file over the size limit before sending it', async () => {
    renderSection()
    await open()
    const big = new File([new Uint8Array(10 * 1024 * 1024 + 1)], 'big.png', { type: 'image/png' })
    await attach(big)
    expect(screen.getByRole('alert')).toHaveTextContent('big.png')
    expect(screen.queryByRole('button', { name: 'Remove big.png' })).toBeNull()
  })

  it('offers no files where the finding takes none', async () => {
    renderSection(false)
    await open()
    expect(screen.queryByRole('button', { name: 'Attach file' })).toBeNull()
  })

  it('offers nothing to a reader', () => {
    canWrite = false
    renderSection()
    expect(screen.queryByRole('button', { name: 'Add evidence' })).toBeNull()
  })

  it('shows an uploaded picture as a tile that opens large', () => {
    const file = {
      id: 'a-2',
      filename: 'login-page.png',
      content_type: 'image/png',
      size: 3,
      url: '/api/v1/attachments/a-2',
    }
    renderSection(true, [file as never])
    expect(screen.getByRole('button', { name: 'Open login-page.png large' })).toBeInTheDocument()
  })

  it('shows an uploaded file once, not again as an empty note', () => {
    const file = {
      id: 'a-1',
      filename: 'trace.txt',
      content_type: 'text/plain',
      size: 3,
      url: '/api/v1/attachments/a-1',
    }
    // The notes route answers with the finding's file records too.
    notes = [
      {
        id: 'a-1',
        kind: 'file',
        filename: 'trace.txt',
        content_type: 'text/plain',
        description: '',
      },
    ]
    renderSection(true, [file as never])
    expect(screen.queryByRole('button', { name: 'Delete evidence note' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Delete trace.txt' })).toBeInTheDocument()
  })

  it('writes no chip for the plain type, and shows one a person chose', () => {
    notes = [
      {
        id: 'n-1',
        kind: 'note',
        type: 'note',
        description: 'seen twice',
        created_at: '2026-10-01T00:00:00Z',
      },
      {
        id: 'n-2',
        kind: 'note',
        type: 'request log',
        description: 'the request',
        created_at: '2026-10-02T00:00:00Z',
      },
    ]
    renderSection(true, [])
    expect(screen.queryByText('note')).toBeNull()
    expect(screen.getByText('request log')).toBeInTheDocument()
  })

  it('draws a note and a file as the same row', () => {
    notes = [{ id: 'n-1', kind: 'note', description: 'seen', created_at: '2026-10-01T00:00:00Z' }]
    const file = {
      id: 'a-1',
      filename: 'trace.txt',
      content_type: 'text/plain',
      size: 3,
      url: '/api/v1/attachments/a-1',
      created_at: '2026-10-02T00:00:00Z',
    }
    const { container } = renderSection(true, [file as never])
    const rows = [...container.querySelectorAll('[data-slot="evidence-row"]')]
    expect(rows).toHaveLength(2)
    expect(new Set(rows.map((r) => r.className)).size).toBe(1)
    const bins = rows.map((r) => r.lastElementChild)
    expect(new Set(bins.map((b) => b?.className)).size).toBe(1)
  })

  it('lists notes and files together, newest first', () => {
    notes = [
      { id: 'n-1', kind: 'note', description: 'older note', created_at: '2026-10-01T00:00:00Z' },
      { id: 'n-2', kind: 'note', description: 'newest note', created_at: '2026-10-03T00:00:00Z' },
    ]
    const file = {
      id: 'a-1',
      filename: 'trace.txt',
      content_type: 'text/plain',
      size: 3,
      url: '/api/v1/attachments/a-1',
      created_at: '2026-10-02T00:00:00Z',
    }
    const { container } = renderSection(true, [file as never])
    const text = container.textContent ?? ''
    expect(text.indexOf('newest note')).toBeLessThan(text.indexOf('trace.txt'))
    expect(text.indexOf('trace.txt')).toBeLessThan(text.indexOf('older note'))
  })
})
