import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { OrganizationSetupSettings } from '../components/organization-setup-settings'
import type { OrganizationSetup } from '../api/use-organization-setup'

const mocks = vi.hoisted(() => ({
  save: vi.fn(),
  keep: vi.fn(),
  changed: vi.fn(),
  success: vi.fn(),
  error: vi.fn(),
}))

vi.mock('sonner', () => ({ toast: { success: mocks.success, error: mocks.error } }))
vi.mock('../api/use-organization-setup', () => ({
  saveOrganizationSetup: mocks.save,
  keepOrganizationSetup: mocks.keep,
}))
vi.mock('../api/use-console-factors', () => ({ useConsoleFactors: () => ({ data: undefined }) }))

const QUESTION = 'May organization owners set up their own sign-in?'
const ROW = 'Owners set up their own sign-in'

function setup(patch: Partial<OrganizationSetup> = {}): OrganizationSetup {
  return { owners: false, needs_answer: false, source: 'default', version: 4, ...patch }
}

function show(settings: OrganizationSetup, canEdit = true) {
  return render(
    <OrganizationSetupSettings settings={settings} canEdit={canEdit} onChanged={mocks.changed} />
  )
}

describe('OrganizationSetupSettings', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mocks.save.mockResolvedValue({})
    mocks.keep.mockResolvedValue({})
  })

  it('asks the question an upgrade left open, and not otherwise', () => {
    const view = show(setup({ needs_answer: true }))
    expect(screen.getByText(QUESTION)).toBeInTheDocument()
    view.unmount()
    show(setup())
    expect(screen.queryByText(QUESTION)).not.toBeInTheDocument()
  })

  it('keeps it as it is without a reason or a dialog', async () => {
    const user = userEvent.setup()
    show(setup({ needs_answer: true }))
    await user.click(screen.getByRole('button', { name: 'Keep as it is' }))
    await waitFor(() => expect(mocks.keep).toHaveBeenCalledTimes(1))
    expect(mocks.save).not.toHaveBeenCalled()
    expect(mocks.changed).toHaveBeenCalled()
  })

  it('allows with a reason and the version it read', async () => {
    const user = userEvent.setup()
    show(setup({ needs_answer: true }))
    await user.click(screen.getByRole('button', { name: 'Allow' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByRole('textbox'), 'Owners asked for it')
    await user.click(within(dialog).getByRole('button', { name: 'Allow' }))
    await waitFor(() =>
      expect(mocks.save).toHaveBeenCalledWith({
        owners: true,
        reason: 'Owners asked for it',
        version: 4,
      })
    )
    expect(mocks.changed).toHaveBeenCalled()
  })

  it('turns off from the switch only after a reason', async () => {
    const user = userEvent.setup()
    show(setup({ owners: true }))
    await user.click(screen.getByRole('switch', { name: ROW }))
    expect(mocks.save).not.toHaveBeenCalled()
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByRole('textbox'), 'Audit finding 12')
    await user.click(within(dialog).getByRole('button', { name: 'Turn off' }))
    await waitFor(() =>
      expect(mocks.save).toHaveBeenCalledWith({
        owners: false,
        reason: 'Audit finding 12',
        version: 4,
      })
    )
  })

  it('shows a refusal and keeps the typed reason', async () => {
    const user = userEvent.setup()
    mocks.save.mockRejectedValue(new Error('boom'))
    show(setup())
    await user.click(screen.getByRole('switch', { name: ROW }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByRole('textbox'), 'Owners asked for it')
    await user.click(within(dialog).getByRole('button', { name: 'Allow' }))
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument()
    expect(within(dialog).getByRole('textbox')).toHaveValue('Owners asked for it')
  })

  it('reads again when the question was already answered', async () => {
    const user = userEvent.setup()
    mocks.keep.mockRejectedValue(new Error('already answered'))
    show(setup({ needs_answer: true }))
    await user.click(screen.getByRole('button', { name: 'Keep as it is' }))
    await waitFor(() => expect(mocks.changed).toHaveBeenCalled())
    expect(mocks.error).toHaveBeenCalledWith('already answered')
  })

  it('lets an administrator who may not change it only read', () => {
    show(setup({ needs_answer: true }), false)
    expect(screen.getByRole('switch', { name: ROW })).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Allow' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Keep as it is' })).not.toBeInTheDocument()
  })
})
