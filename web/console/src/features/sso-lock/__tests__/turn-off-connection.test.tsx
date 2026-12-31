import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

import { AdminApiError } from '@console/lib/admin-api/client'
import type { ConnectionNumbers, TurnOffResult } from '../api/use-sign-in-lock'
import { SignInLockNotice } from '../components/sign-in-lock-notice'
import { TurnOffConnectionAction } from '../components/turn-off-connection'

const state = vi.hoisted(() => ({
  preview: vi.fn(),
  lock: undefined as unknown,
  error: undefined as unknown,
  turnOff: vi.fn(),
  unlock: vi.fn(),
  lockSetup: vi.fn(),
}))
vi.mock('../api/use-sign-in-lock', () => ({
  useTurnOffPreview: (...args: unknown[]) => state.preview(...args),
  useSignInLock: () => ({ data: state.lock, error: state.error, mutate: vi.fn() }),
  turnOffConnection: state.turnOff,
  unlockSignIn: state.unlock,
  lockSignIn: state.lockSetup,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const numbers = (patch: Partial<ConnectionNumbers> = {}): ConnectionNumbers => ({
  signed_out: 40,
  may_lose_access: 3,
  owners: 2,
  owners_still_in: 2,
  ...patch,
})
const answer = (patch: Partial<TurnOffResult> = {}): TurnOffResult => ({
  provider: 'entra_id',
  name: 'Corp',
  required: false,
  locked: true,
  numbers: numbers(),
  ...patch,
})

async function openDialog(onDone = vi.fn()) {
  const user = userEvent.setup()
  render(
    <TurnOffConnectionAction
      tenantId="o1"
      organization="Example Corp"
      connectionId="c1"
      label="Microsoft"
      onDone={onDone}
    />
  )
  await user.click(screen.getByRole('button', { name: 'Turn off now' }))
  return { user, onDone, dialog: screen.getByRole('dialog') }
}
const submit = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.type(screen.getByLabelText(/^reason/i), 'The directory was taken over')
  await user.type(screen.getByLabelText(/authenticator/i), '123456')
  const buttons = screen.getAllByRole('button', { name: 'Turn off now' })
  await user.click(buttons[buttons.length - 1])
}

describe('Turn off a sign-in connection', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.preview.mockReturnValue({ data: answer() })
    state.turnOff.mockResolvedValue(answer())
    state.lock = undefined
    state.error = undefined
  })

  it('groups the digits of large numbers', async () => {
    state.preview.mockReturnValue({
      data: answer({ numbers: numbers({ signed_out: 1240, may_lose_access: 1198 }) }),
    })
    const { dialog } = await openDialog()
    expect(dialog).toHaveTextContent('1,240')
    expect(dialog).toHaveTextContent('1,198')
  })

  it('shows the numbers first and locks unless told otherwise', async () => {
    const { user, onDone, dialog } = await openDialog()
    expect(dialog).toHaveTextContent('Turn off Microsoft for Example Corp now?')
    expect(dialog).toHaveTextContent('40')
    expect(dialog).toHaveTextContent('2 of 2')
    expect(dialog).toHaveTextContent('API keys and AI connections keep working')
    expect(dialog).toHaveTextContent('or with none recorded, end now')
    expect(dialog).toHaveTextContent('directory provisioning is paused')
    expect(dialog).toHaveTextContent(
      'Keep it locked if the directory or an owner may be taken over'
    )
    expect(dialog).toHaveTextContent('Owners are told and see the reason')
    expect(screen.getByRole('radiogroup', { name: 'Afterwards' })).toBeInTheDocument()
    expect(state.preview).toHaveBeenLastCalledWith('o1', 'c1', {
      stopRequiring: false,
      locked: true,
    })
    expect(screen.getByRole('radio', { name: /Keep it locked/ })).toBeChecked()
    await submit(user)
    await waitFor(() =>
      expect(state.turnOff).toHaveBeenCalledWith('o1', 'c1', {
        reason: 'The directory was taken over',
        locked: true,
        stopRequiring: false,
        totpCode: '123456',
      })
    )
    expect(onDone).toHaveBeenCalled()
  })

  it('counts again when members may use their passwords, and warns when no owner gets in', async () => {
    state.preview.mockImplementation((_t: string, _c: string, { stopRequiring: stop }) => ({
      data: answer({
        required: true,
        numbers: numbers(
          stop ? { may_lose_access: 1 } : { may_lose_access: 42, owners_still_in: 0 }
        ),
      }),
    }))
    const { user, dialog } = await openDialog()
    expect(dialog).toHaveTextContent('42')
    expect(screen.getByRole('alert')).toHaveTextContent(/nobody can manage Example Corp/)
    expect(screen.getByRole('alert')).toHaveTextContent(/two-factor.*stop requiring/i)
    await user.click(screen.getByRole('checkbox', { name: /Stop requiring single sign-on/ }))
    expect(state.preview).toHaveBeenLastCalledWith('o1', 'c1', {
      stopRequiring: true,
      locked: true,
    })
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await user.click(screen.getByRole('radio', { name: /Do not lock/ }))
    expect(state.preview).toHaveBeenLastCalledWith('o1', 'c1', {
      stopRequiring: true,
      locked: false,
    })
    expect(dialog).toHaveTextContent('until it is proposed again and an owner approves')
    await submit(user)
    await waitFor(() =>
      expect(state.turnOff).toHaveBeenCalledWith(
        'o1',
        'c1',
        expect.objectContaining({ locked: false, stopRequiring: true })
      )
    )
  })

  it('asks for no two-factor when single sign-on is not required', async () => {
    state.preview.mockReturnValue({ data: answer({ numbers: numbers({ owners_still_in: 0 }) }) })
    await openDialog()
    expect(screen.getByRole('alert')).not.toHaveTextContent(/two-factor/)
  })

  it('can be used when the numbers cannot be read', async () => {
    state.preview.mockReturnValue({ error: new Error('slow') })
    const { user, dialog } = await openDialog()
    expect(dialog).toHaveTextContent('The numbers could not be read. You can still turn it off.')
    await submit(user)
    await waitFor(() => expect(state.turnOff).toHaveBeenCalled())
  })

  it('says when single sign-on is still required', async () => {
    state.turnOff.mockResolvedValue(answer({ stop_requiring_failed: true }))
    const { user } = await openDialog()
    await submit(user)
    await waitFor(() =>
      expect(toast.warning).toHaveBeenCalledWith(
        expect.stringContaining('still required'),
        expect.anything()
      )
    )
  })
})

describe('The lock', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.error = undefined
    state.lock = {
      locked: true,
      at: '2026-12-28T14:05:00.123456Z',
      reason: 'the directory was taken over',
      by: 'admin@example.com',
    }
  })
  const notice = (canManage = true, connectionOn: boolean | undefined = false) =>
    render(
      <SignInLockNotice
        tenantId="o1"
        organization="Example Corp"
        canManage={canManage}
        connectionOn={connectionOn}
        onChanged={vi.fn()}
      />
    )

  it('says who, when and why, and unlocks with a reason', async () => {
    const user = userEvent.setup()
    state.unlock.mockResolvedValue({ locked: false })
    notice()
    expect(screen.getByText('Locked')).toBeInTheDocument()
    expect(screen.getByText(/admin@example\.com/)).toHaveTextContent('the directory was taken over')
    await user.click(screen.getByRole('button', { name: 'Unlock' }))
    await user.type(screen.getByLabelText(/^reason/i), 'The directory is safe')
    await user.type(screen.getByLabelText(/authenticator/i), '123456')
    const buttons = screen.getAllByRole('button', { name: 'Unlock' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(state.unlock).toHaveBeenCalledWith('o1', {
        reason: 'The directory is safe',
        lockedAt: '2026-12-28T14:05:00.123456Z',
        totpCode: '123456',
      })
    )
  })

  it('unlocks the lock it was opened for, not one that came after', async () => {
    const user = userEvent.setup()
    state.unlock.mockResolvedValue({ locked: false })
    const { rerender } = notice()
    await user.click(screen.getByRole('button', { name: 'Unlock' }))
    // The window got the focus back, and the lock was read again.
    state.lock = { locked: true, at: '2026-12-28T15:00:00Z', reason: 'locked again' }
    rerender(
      <SignInLockNotice
        tenantId="o1"
        organization="Example Corp"
        canManage
        connectionOn={false}
        onChanged={vi.fn()}
      />
    )
    await user.type(screen.getByLabelText(/^reason/i), 'The directory is safe')
    await user.type(screen.getByLabelText(/authenticator/i), '123456')
    const buttons = screen.getAllByRole('button', { name: 'Unlock' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(state.unlock).toHaveBeenCalledWith(
        'o1',
        expect.objectContaining({ lockedAt: '2026-12-28T14:05:00.123456Z' })
      )
    )
  })

  it('offers nothing to a read-only administrator, and is silent when unlocked', () => {
    const { rerender } = notice(false)
    expect(screen.queryByRole('button', { name: 'Unlock' })).not.toBeInTheDocument()
    state.lock = { locked: false }
    rerender(
      <SignInLockNotice
        tenantId="o1"
        organization="Example Corp"
        canManage
        connectionOn
        onChanged={vi.fn()}
      />
    )
    expect(screen.queryByText('Locked')).not.toBeInTheDocument()
  })

  it('warns about a connection that was turned on after the lock', () => {
    state.lock = { locked: true, turned_on_since: [{ provider: 'entra_id', name: 'Corp' }] }
    notice()
    expect(screen.getByText(/Corp was turned on after the lock/)).toBeInTheDocument()
  })

  it('locks the setup when no connection is on', async () => {
    const user = userEvent.setup()
    state.lock = { locked: false }
    state.lockSetup.mockResolvedValue({ signed_out: 2 })
    notice()
    await user.click(screen.getByRole('button', { name: 'Lock sign-in setup' }))
    expect(screen.getByRole('dialog')).toHaveTextContent(
      'Directory provisioning pauses while locked.'
    )
    await user.type(screen.getByLabelText(/^reason/i), 'The directory was taken over')
    await user.type(screen.getByLabelText(/authenticator/i), '123456')
    const buttons = screen.getAllByRole('button', { name: 'Lock sign-in setup' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(state.lockSetup).toHaveBeenCalledWith('o1', {
        reason: 'The directory was taken over',
        totpCode: '123456',
      })
    )
  })

  it.each([
    ['a connection is on', true, true],
    ['it is not known whether one is', true, undefined],
    ['the administrator may only read', false, false],
  ])('does not offer that when %s', (_name, canManage, connectionOn) => {
    state.lock = { locked: false }
    render(
      <SignInLockNotice
        tenantId="o1"
        organization="Example Corp"
        canManage={canManage}
        connectionOn={connectionOn}
        onChanged={vi.fn()}
      />
    )
    expect(screen.queryByRole('button', { name: 'Lock sign-in setup' })).not.toBeInTheDocument()
  })

  it('does not look unlocked when the lock cannot be read', () => {
    state.lock = undefined
    state.error = new AdminApiError('x', 500)
    notice()
    expect(screen.getByText(/could not be read/i)).toBeInTheDocument()
  })
})
