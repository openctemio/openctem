import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { AIMaskingConnection } from '../../api/use-ai-masking'
import { ApiClientError } from '@/lib/api/error-handler'
import { AIRealData } from '../ai-real-data'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const allow = vi.fn()
const stop = vi.fn()
vi.mock('../../api/use-ai-masking', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/use-ai-masking')>()),
  allowRealData: (...a: unknown[]) => allow(...a),
  stopRealData: (...a: unknown[]) => stop(...a),
}))

const own: AIMaskingConnection = {
  id: 'own',
  provider: 'openai_compatible',
  base_url: 'https://llm.example.com/v1',
  version: 'v1',
  may_have_real_data: true,
  real_data: false,
  real_secrets: false,
}
const saved = vi.fn()
const changed = vi.fn()
const show = (over: Partial<AIMaskingConnection> = {}, canEdit = true) =>
  render(
    <AIRealData
      connection={{ ...own, ...over }}
      canEdit={canEdit}
      onSaved={saved}
      onChanged={changed}
    />
  )

// API docs: specs/ai-masking-per-connection.md
describe('AIRealData', () => {
  beforeEach(() => {
    allow.mockReset().mockResolvedValue({ next: true })
    stop.mockReset().mockResolvedValue({ next: true })
    saved.mockReset()
    changed.mockReset()
  })

  it('is offered only for a connection that may have real data', () => {
    const { container } = show({ may_have_real_data: false })
    expect(container).toBeEmptyDOMElement()
  })

  it('names the address and sends only after the person confirmed control', async () => {
    show()
    expect(screen.queryByRole('switch', { name: 'Secret values too' })).toBeNull()
    await userEvent.click(screen.getByRole('switch', { name: 'Send real data to this model' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('go to https://llm.example.com/v1')
    const send = within(dialog).getByRole('button', { name: 'Send' })
    expect(send).toBeDisabled()
    await userEvent.click(within(dialog).getByRole('checkbox', { name: /runs under our control/ }))
    await userEvent.click(send)
    await waitFor(() => expect(saved).toHaveBeenCalledWith({ next: true }))
    expect(allow).toHaveBeenCalledExactlyOnceWith('data', expect.objectContaining(own))
  })

  it('sends the version that was shown when the person was asked, and reloads when it is old', async () => {
    allow.mockRejectedValue(new ApiClientError('raw', 'AI_CONNECTION_CHANGED', 409))
    const { rerender } = show()
    await userEvent.click(screen.getByRole('switch', { name: 'Send real data to this model' }))
    const dialog = await screen.findByRole('alertdialog')
    // The page reads the settings again while the question is open.
    rerender(
      <AIRealData
        connection={{ ...own, version: 'v2', base_url: 'https://other.example.com/v1' }}
        canEdit
        onSaved={saved}
        onChanged={changed}
      />
    )
    expect(dialog).toHaveTextContent('go to https://llm.example.com/v1')
    await userEvent.click(within(dialog).getByRole('checkbox'))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Send' }))
    await waitFor(() => expect(changed).toHaveBeenCalledOnce())
    expect(allow).toHaveBeenCalledExactlyOnceWith(
      'data',
      expect.objectContaining({ version: 'v1' })
    )
    expect(saved).not.toHaveBeenCalled()
  })

  it('offers secret values as a second choice while real data is on', async () => {
    show({ real_data: true })
    await userEvent.click(screen.getByRole('switch', { name: 'Secret values too' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent(/Passwords, keys and tokens/)
    await userEvent.click(within(dialog).getByRole('checkbox'))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Send' }))
    await waitFor(() => expect(allow).toHaveBeenCalledExactlyOnceWith('secrets', expect.anything()))
  })

  it('says masked now while it is off, and what goes out while it is on', () => {
    const { unmount } = show()
    expect(screen.getByText(/^Masked now/)).toBeInTheDocument()
    unmount()
    show({ real_data: true })
    expect(screen.queryByText(/^Masked now/)).toBeNull()
    expect(
      screen.getByText('go unmasked to https://llm.example.com/v1', { exact: false })
    ).toBeInTheDocument()
  })

  it('turns off with one click', async () => {
    show({ real_data: true, real_secrets: true })
    await userEvent.click(screen.getByRole('switch', { name: 'Secret values too' }))
    expect(stop).toHaveBeenCalledExactlyOnceWith('secrets')
    await userEvent.click(screen.getByRole('switch', { name: 'Send real data to this model' }))
    expect(stop).toHaveBeenLastCalledWith('data')
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('only shows the state to someone who may not change it', () => {
    show({ real_data: true }, false)
    for (const s of screen.getAllByRole('switch')) expect(s).toBeDisabled()
  })

  // API docs: specs/ai-rights.md, R2
  it('lets somebody who may only lower limits turn it off, never on', async () => {
    const limited = (over: Partial<AIMaskingConnection>) => (
      <AIRealData
        connection={{ ...own, ...over }}
        canEdit={false}
        canStop
        onSaved={saved}
        onChanged={changed}
      />
    )
    const { rerender } = render(limited({}))
    expect(screen.getByRole('switch', { name: 'Send real data to this model' })).toBeDisabled()
    rerender(limited({ real_data: true }))
    expect(screen.getByRole('switch', { name: 'Secret values too' })).toBeDisabled()
    await userEvent.click(screen.getByRole('switch', { name: 'Send real data to this model' }))
    await waitFor(() => expect(stop).toHaveBeenCalledExactlyOnceWith('data'))
    expect(allow).not.toHaveBeenCalled()
  })

  // API docs: specs/ai-internal-platform-model.md
  const platform: Partial<AIMaskingConnection> = {
    id: 'platform',
    provider: undefined,
    base_url: undefined,
    run_by: 'Example IT',
    mark: 'mark-1',
  }

  it("names who runs the platform's internal model, not an address", async () => {
    show(platform)
    await userEvent.click(screen.getByRole('switch', { name: 'Send real data to this model' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent("go to the platform's model, run by Example IT")
    expect(dialog).not.toHaveTextContent(/under our control/)
    const send = within(dialog).getByRole('button', { name: 'Send' })
    expect(send).toBeDisabled()
    await userEvent.click(within(dialog).getByRole('checkbox', { name: /Example IT/ }))
    await userEvent.click(send)
    await waitFor(() =>
      expect(allow).toHaveBeenCalledExactlyOnceWith(
        'data',
        expect.objectContaining({ mark: 'mark-1' })
      )
    )
  })

  it('says when real data ended because the platform changed its model', () => {
    show({
      ...platform,
      may_have_real_data: false,
      run_by: undefined,
      mark: undefined,
      ended_at: '2026-12-20T09:00:00Z',
    })
    expect(screen.getByText(/Real data is off: the platform's model changed/)).toBeInTheDocument()
    expect(screen.queryByRole('switch')).toBeNull()
  })
})
