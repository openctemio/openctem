import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { AIMaskingConnection } from '../../api/use-ai-masking'
import { ApiClientError } from '@/lib/api/error-handler'
import { AIEvidence } from '../ai-evidence'

const toastError = vi.fn()
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: (...a: unknown[]) => toastError(...a) },
}))
const allow = vi.fn()
const stop = vi.fn()
vi.mock('../../api/use-ai-masking', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/use-ai-masking')>()),
  allowEvidence: (...a: unknown[]) => allow(...a),
  stopEvidence: (...a: unknown[]) => stop(...a),
}))

const own: AIMaskingConnection = {
  id: 'own',
  provider: 'openai_compatible',
  base_url: 'https://llm.example.com/v1',
  version: 'v1',
  may_have_real_data: true,
  real_data: false,
  real_secrets: false,
  may_have_evidence: true,
  evidence: false,
}
const saved = vi.fn()
const changed = vi.fn()
const card = (over: Partial<AIMaskingConnection> = {}, canEdit = true) => (
  <AIEvidence
    connection={{ ...own, ...over }}
    canEdit={canEdit}
    onSaved={saved}
    onChanged={changed}
  />
)
const theSwitch = () => screen.getByRole('switch', { name: 'Send what scanners recorded' })

// API docs: specs/ai-evidence.md, R1 and R2
describe('AIEvidence', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    allow.mockResolvedValue({ next: true })
    stop.mockResolvedValue({ next: true })
  })

  it('is offered only for a connection that may get it, also by an older server', () => {
    const { container, rerender } = render(card({ may_have_evidence: false }))
    expect(container).toBeEmptyDOMElement()
    rerender(card({ may_have_evidence: undefined }))
    expect(container).toBeEmptyDOMElement()
  })

  it('is off at first and says what is missing without it', () => {
    render(card())
    expect(theSwitch()).not.toBeChecked()
    expect(screen.getByText(/cannot call a web or network finding a false positive/)).toBeVisible()
  })

  it('names what goes where before it is turned on', async () => {
    render(card())
    await userEvent.click(theSwitch())
    expect(allow).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('go to https://llm.example.com/v1')
    expect(dialog).toHaveTextContent(/without login data/)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Send' }))
    await waitFor(() => expect(saved).toHaveBeenCalledWith({ next: true }))
    expect(allow).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ version: 'v1' }))
  })

  it('names the platform model without an address, and a hosted provider by its name', async () => {
    const { unmount } = render(card({ id: 'platform', base_url: '', provider: '' }))
    await userEvent.click(theSwitch())
    expect(await screen.findByRole('alertdialog')).toHaveTextContent("go to the platform's model")
    unmount()
    render(card({ base_url: '', provider: 'claude' }))
    await userEvent.click(theSwitch())
    expect(await screen.findByRole('alertdialog')).toHaveTextContent(/go to .*Claude/)
  })

  it('answers for the connection that was shown, and reads again when it changed', async () => {
    allow.mockRejectedValue(new ApiClientError('raw', 'AI_CONNECTION_CHANGED', 409))
    const { rerender } = render(card())
    await userEvent.click(theSwitch())
    const dialog = await screen.findByRole('alertdialog')
    rerender(card({ version: 'v2', base_url: 'https://other.example.com/v1' }))
    expect(dialog).toHaveTextContent('go to https://llm.example.com/v1')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Send' }))
    await waitFor(() => expect(changed).toHaveBeenCalledOnce())
    expect(allow).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ version: 'v1' }))
    expect(toastError).toHaveBeenCalledWith('The connection has changed. Look at it again.')
    expect(saved).not.toHaveBeenCalled()
  })

  it('is turned off with one click', async () => {
    render(card({ evidence: true }))
    await userEvent.click(theSwitch())
    await waitFor(() => expect(stop).toHaveBeenCalledOnce())
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  })

  it('cannot be changed without the right', () => {
    render(card({}, false))
    expect(theSwitch()).toBeDisabled()
  })

  // API docs: specs/ai-rights.md, R2
  it('lets somebody who may only lower limits turn it off, never on', async () => {
    const limited = (evidence: boolean) => (
      <AIEvidence
        connection={{ ...own, evidence }}
        canEdit={false}
        canStop
        onSaved={saved}
        onChanged={changed}
      />
    )
    const { rerender } = render(limited(false))
    expect(theSwitch()).toBeDisabled()
    rerender(limited(true))
    await userEvent.click(theSwitch())
    await waitFor(() => expect(stop).toHaveBeenCalledOnce())
    expect(allow).not.toHaveBeenCalled()
  })
})
