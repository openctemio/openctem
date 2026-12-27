import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { markPlatformAIInternal, unmarkPlatformAIInternal } from '../api/use-platform-settings'
import { PlatformAIInternal } from '../components/platform-ai-internal'
import type { PlatformAISettings } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  markPlatformAIInternal: vi.fn(),
  unmarkPlatformAIInternal: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

const settings = {
  enabled: true,
  provider: 'openai_compatible',
  base_url: 'http://10.0.0.5:11434/v1',
  may_be_internal: true,
  organizations: 3,
  version: 4,
} as PlatformAISettings

const saved = vi.fn()
const show = (over: Partial<PlatformAISettings> = {}, canEdit = true, dirty = false) =>
  render(
    <PlatformAIInternal
      settings={{ ...settings, ...over }}
      canEdit={canEdit}
      dirty={dirty}
      onSaved={saved}
    />
  )

// API docs: specs/ai-internal-platform-model.md
describe('Internal platform model', () => {
  beforeEach(() => {
    vi.mocked(markPlatformAIInternal).mockReset().mockResolvedValue(settings)
    vi.mocked(unmarkPlatformAIInternal).mockReset().mockResolvedValue(settings)
    saved.mockReset()
  })

  it('is offered only for a server that can be marked', () => {
    const { container } = show({ may_be_internal: false })
    expect(container).toBeEmptyDOMElement()
  })

  it('needs a name and the confirmation, says how many organizations can choose, and sends the version', async () => {
    show()
    expect(screen.getByText(/3 organizations/)).toBeInTheDocument()
    const mark = screen.getByRole('button', { name: 'Mark as internal' })
    const name = screen.getByLabelText('Who runs it')
    const control = screen.getByRole('checkbox', { name: /inside our network/ })
    expect(screen.queryByRole('alert')).toBeNull()

    // Pressed with nothing filled in: both are marked, the first has the focus.
    await userEvent.click(mark)
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(name).toHaveAccessibleDescription(/Enter who runs this model/)
    expect(control).toHaveAccessibleDescription('Confirm this to mark the model.')
    await waitFor(() => expect(name).toHaveFocus())

    await userEvent.type(name, 'Example IT')
    expect(name).not.toHaveAttribute('aria-invalid')
    await userEvent.click(mark)
    expect(screen.queryByRole('alertdialog')).toBeNull()
    await waitFor(() => expect(control).toHaveFocus())

    await userEvent.click(control)
    expect(screen.queryByRole('alert')).toBeNull()
    await userEvent.click(mark)
    expect(screen.getByRole('alertdialog')).toHaveTextContent('http://10.0.0.5:11434/v1')
    await userEvent.type(screen.getByLabelText('Reason'), 'own data centre')
    await userEvent.click(screen.getByRole('button', { name: 'Mark as internal' }))
    await waitFor(() =>
      expect(markPlatformAIInternal).toHaveBeenCalledExactlyOnceWith({
        run_by: 'Example IT',
        passes_nothing_on: true,
        reason: 'own data centre',
        version: 4,
      })
    )
    expect(saved).toHaveBeenCalled()
  })

  it('removes the mark with a reason', async () => {
    show({ internal: { run_by: 'Example IT', changed_by: 'root@example.test' } })
    expect(screen.getByText(/run by Example IT/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Remove the mark' }))
    await userEvent.type(screen.getByLabelText('Reason'), 'moved')
    await userEvent.click(screen.getByRole('button', { name: 'Remove the mark' }))
    await waitFor(() =>
      expect(unmarkPlatformAIInternal).toHaveBeenCalledExactlyOnceWith({
        reason: 'moved',
        version: 4,
      })
    )
  })

  it('waits for unsaved changes and shows a reader the state only', () => {
    const { unmount } = show({}, true, true)
    expect(screen.getByLabelText('Who runs it')).toBeDisabled()
    unmount()
    show({ internal: { run_by: 'Example IT' } }, false)
    expect(screen.getByText(/run by Example IT/)).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
  })
})
