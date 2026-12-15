/**
 * Upload template keeps its button pressable: pressing it on an unfinished
 * form names each missing field under it and sends nothing, instead of a
 * button that sits disabled with no reason (UX-102).
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AddScannerTemplateDialog } from '../add-scanner-template-dialog'

const create = vi.fn()
vi.mock('@/lib/api/scanner-template-hooks', () => ({
  useCreateScannerTemplate: () => ({ trigger: create, isMutating: false }),
  useValidateScannerTemplate: () => ({ trigger: vi.fn() }),
  invalidateScannerTemplatesCache: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('AddScannerTemplateDialog', () => {
  it('keeps Upload template pressable and names what is missing', async () => {
    render(<AddScannerTemplateDialog open onOpenChange={vi.fn()} />)
    const upload = screen.getByRole('button', { name: 'Upload template' })
    expect(upload).toBeEnabled()
    await userEvent.click(upload)
    expect(await screen.findByText('Name is required')).toBeInTheDocument()
    expect(screen.getByText('Template type is required')).toBeInTheDocument()
    expect(screen.getByText('Template content is required')).toBeInTheDocument()
    expect(create).not.toHaveBeenCalled()
  })

  it('shows example values as hints', () => {
    render(<AddScannerTemplateDialog open onOpenChange={vi.fn()} />)
    expect(screen.getByPlaceholderText('e.g. my-custom-template')).toBeInTheDocument()
    expect(screen.getByPlaceholderText('e.g. sqli, owasp, web')).toBeInTheDocument()
  })
})
