/**
 * The only owner, without a code of their own: the authenticator is set up
 * inside the turn-on dialog, and its first code turns the connection on.
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

import { OwnSignInSetup, type OwnSignInData } from '../draft-setup'
import type { Draft, DraftReview, TurnOnWay } from '../types'

const api = vi.hoisted(() => ({
  createDraft: vi.fn(),
  updateDraft: vi.fn(),
  discardDraft: vi.fn(),
  getDraftReview: vi.fn(),
  sendBackDraft: vi.fn(),
  turnOnDraft: vi.fn(),
  requestEmailCode: vi.fn(),
  startCodeSetup: vi.fn(),
  startNewPhone: vi.fn(),
  confirmNewPhone: vi.fn(),
}))
vi.mock('../api', () => ({
  ...api,
  useDraftTest: () => ({ phase: 'idle', result: null, cancel: () => {}, start: vi.fn() }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example Corp' } }),
}))
const signInAgain = vi.hoisted(() => vi.fn())
vi.mock('@/stores/auth-store', () => ({ signInAgainAtProvider: signInAgain }))
vi.mock('@/hooks/use-display-user', () => ({
  useDisplayUser: () => ({ name: 'Lan Tran', email: 'lan.tran@example.com' }),
}))
vi.mock('../use-web-return-address', () => ({ useWebReturnAddress: () => '' }))

const draft: Draft = {
  id: 'd1',
  provider: 'entra_id',
  client_id: '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
  directory_id: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
  client_secret_expires_on: null,
  revision: 3,
  state: 'tested',
  prepared_by: 'Lan Tran',
  prepared_at: new Date().toISOString(),
  test: {
    status: 'passed',
    by: 'Lan Tran',
    account: 'lan.tran@example.com',
    workspace_domain: null,
    at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 86_400_000).toISOString(),
  },
  sent_back_at: null,
  replaces_connection_id: null,
}
const review = (over: Partial<DraftReview> = {}): DraftReview => ({
  provider: 'entra_id',
  client_id: draft.client_id,
  directory_id: draft.directory_id,
  revision: 3,
  prepared_by: { name: 'Lan Tran', role: 'owner' },
  prepared_at: draft.prepared_at,
  test: draft.test,
  replaces: null,
  members: 1,
  sso_required: false,
  new_people: { domains: [], role: '' },
  seen: 'abc',
  ...over,
})

// Only what the server can answer: a Go test keeps this list equal to it.
const WAYS = JSON.parse(
  readFileSync(
    resolve(__dirname, '../../../../../../server/internal/app/ownersso/testdata/turn_on_ways.json'),
    'utf8'
  )
) as Record<string, TurnOnWay>
type Way = keyof typeof WAYS
const CODES = ['aaaa-1111', 'bbbb-2222']
const URI = 'otpauth://totp/OpenCTEM:lan.tran@example.com?secret=ABC&issuer=OpenCTEM'

const onChanged = vi.fn()
function data(way: Way = 'set_up_mail', anotherOwnerCan = false): OwnSignInData {
  if (!WAYS[way]) throw new Error(`the server never answers ${way}`)
  return {
    setup: { allowed: true, reason: null, locked: null },
    drafts: [draft],
    connections: [],
    return_addresses: { entra_id: '', google_workspace: '' },
    turn_on: { ...WAYS[way], another_owner_can: anotherOwnerCan },
  }
}
const show = (way?: Way, anotherOwnerCan?: boolean) =>
  render(<OwnSignInSetup data={data(way, anotherOwnerCan)} isOwner onChanged={onChanged} />)

const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
const refuse = (code: string, status = 403) => new ApiClientError('server words', code, status)
const toStepOne = async (way?: Way, anotherOwnerCan?: boolean) => {
  const view = show(way, anotherOwnerCan)
  press('Review')
  await screen.findByRole('button', { name: 'Continue' })
  return view
}
const toApp = async () => {
  await toStepOne()
  press('Continue')
  await screen.findByLabelText(/Code sent to/)
  type(/Code sent to/, '123456')
  press('Continue')
  await screen.findByLabelText('Code from the app')
}
const toDone = async () => {
  await toApp()
  type('Code from the app', '654321')
  press('Turn on')
  await screen.findByText('aaaa-1111')
}
const noOtherOwnerIsAsked = () => {
  expect(document.body.textContent).not.toMatch(/ask (another|an|the other) owner/i)
}

afterEach(() => vi.useRealTimers())
beforeEach(() => {
  vi.resetAllMocks()
  window.history.replaceState(null, '', '/settings/sign-in')
  api.getDraftReview.mockResolvedValue(review())
  api.requestEmailCode.mockResolvedValue({ expires_at: '' })
  api.startCodeSetup.mockResolvedValue({ secret: 'ABC', otpauth_uri: URI })
  api.turnOnDraft.mockResolvedValue({
    connection: { id: 'c1' },
    recovery_codes: CODES,
    refused: null,
  })
})

describe('step 1, the review', () => {
  it('says what follows and asks for no code yet', async () => {
    await toStepOne()
    expect(screen.getByText(/so you set it up in the next step/)).toBeTruthy()
    expect(screen.queryByLabelText('Code from your authenticator app')).toBeNull()
    expect(screen.queryByText(/sign in again/i)).toBeNull()
    expect(screen.queryByText(/Another owner/)).toBeNull()
    expect(api.requestEmailCode).not.toHaveBeenCalled()
  })

  it('says the owner will be asked to sign in again, not by the provider being turned on', async () => {
    await toStepOne('set_up_mail_sign_in')
    expect(screen.getByText('Your sign-in provider will open for a new sign-in.')).toBeTruthy()
  })

  it('adds one quiet line when another owner has a code, naming nobody', async () => {
    await toStepOne('set_up_mail', true)
    expect(screen.getByText('Another owner can turn this on too.')).toBeTruthy()
    noOtherOwnerIsAsked()
  })

  it('signs in again first and asks to come back to this draft', async () => {
    await toStepOne('set_up_mail_sign_in')
    press('Continue')
    expect(signInAgain).toHaveBeenCalledWith('/settings/sign-in?turn_on=d1')
    expect(api.requestEmailCode).not.toHaveBeenCalled()
  })

  it('signs in again when the server says the last sign-in is too old', async () => {
    api.requestEmailCode.mockRejectedValue(refuse('REAUTH_REQUIRED'))
    await toStepOne()
    press('Continue')
    await waitFor(() => expect(signInAgain).toHaveBeenCalledWith('/settings/sign-in?turn_on=d1'))
  })
})

describe('back from the provider', () => {
  it('lands on step 2 of the same draft and sends one code', async () => {
    window.history.replaceState(null, '', '/settings/sign-in?turn_on=d1')
    show()
    expect(await screen.findByLabelText('Code sent to lan.tran@example.com')).toBeTruthy()
    expect(api.getDraftReview).toHaveBeenCalledWith('d1')
    expect(api.requestEmailCode).toHaveBeenCalledTimes(1)
    expect(window.location.search).toBe('')
  })

  it('stays at step 1 when the provider did not sign the owner in again', async () => {
    window.history.replaceState(null, '', '/settings/sign-in?turn_on=d1')
    show('set_up_mail_sign_in')
    await screen.findByRole('button', { name: 'Continue' })
    expect(api.requestEmailCode).not.toHaveBeenCalled()
  })
})

describe('steps 2 to 4', () => {
  it('sets the authenticator up and turns on with its first code', async () => {
    await toApp()
    expect(api.startCodeSetup).toHaveBeenCalledWith({ email_code: '123456' })
    expect(screen.getByText('This code turns on Microsoft for Example Corp.')).toBeTruthy()
    type('Code from the app', '654321')
    press('Turn on')
    await screen.findByText('aaaa-1111')
    expect(api.turnOnDraft).toHaveBeenCalledWith('d1', {
      revision: 3,
      seen: 'abc',
      totp: '654321',
      set_up: true,
    })
    expect(screen.getByRole('heading', { name: 'Microsoft is on' })).toBeTruthy()
    // The page is read again only once the codes are saved.
    expect(onChanged).not.toHaveBeenCalled()
    press('I saved them')
    expect(onChanged).toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('keeps the codes on screen when the page is read again underneath', async () => {
    const view = show()
    press('Review')
    await screen.findByRole('button', { name: 'Continue' })
    press('Continue')
    await screen.findByLabelText(/Code sent to/)
    type(/Code sent to/, '123456')
    press('Continue')
    await screen.findByLabelText('Code from the app')
    type('Code from the app', '654321')
    press('Turn on')
    await screen.findByText('aaaa-1111')
    view.rerender(
      <OwnSignInSetup data={{ ...data('code'), drafts: [] }} isOwner onChanged={onChanged} />
    )
    expect(screen.getByText('aaaa-1111')).toBeTruthy()
  })

  it('asks before closing over codes that are not saved, and gives them back', async () => {
    await toDone()
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
    const ask = await screen.findByRole('alertdialog')
    fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
    expect(screen.getByText('aaaa-1111')).toBeTruthy()
    expect(onChanged).not.toHaveBeenCalled()
  })

  it('warns when the page is left with the codes not saved', async () => {
    await toDone()
    const leaving = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(leaving)
    expect(leaving.defaultPrevented).toBe(true)
  })

  it('says the app is ready when the connection was refused, and still shows the codes', async () => {
    api.turnOnDraft.mockResolvedValue({
      connection: null,
      recovery_codes: CODES,
      refused: 'OTHER_DIRECTORY',
    })
    await toDone()
    expect(
      screen.getByText(
        'Your authenticator app is ready, but the connection is not on yet. Another directory is connected. Disconnect it first.'
      )
    ).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Microsoft is on' })).toBeNull()
  })

  it('says so when the emailed code is wrong, and empties it', async () => {
    api.startCodeSetup.mockRejectedValue(refuse('STEP_UP_FAILED'))
    await toStepOne()
    press('Continue')
    await screen.findByLabelText(/Code sent to/)
    type(/Code sent to/, '000000')
    press('Continue')
    expect(await screen.findByText('This code is wrong or has expired.')).toBeTruthy()
    expect((screen.getByLabelText(/Code sent to/) as HTMLInputElement).value).toBe('')
  })

  it('waits before sending again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    await toStepOne()
    press('Continue')
    expect(await screen.findByText(/You can send again in \d+ seconds/)).toBeTruthy()
    // One second per render: the countdown sets its next timer after each one.
    for (let second = 0; second <= 60; second++) {
      await act(() => vi.advanceTimersByTimeAsync(1000))
    }
    press('Send again')
    await waitFor(() => expect(api.requestEmailCode).toHaveBeenCalledTimes(2))
  })

  it('starts again at step 1 after the dialog was closed', async () => {
    await toApp()
    press('Cancel')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    press('Review')
    await screen.findByRole('button', { name: 'Continue' })
    expect(screen.queryByLabelText('Code from the app')).toBeNull()
  })

  it('goes back to the new values when the draft changed meanwhile', async () => {
    api.turnOnDraft.mockRejectedValue(refuse('DRAFT_CHANGED', 409))
    api.getDraftReview
      .mockResolvedValueOnce(review())
      .mockResolvedValue(review({ client_id: 'new-client-id', revision: 4, seen: 'def' }))
    await toApp()
    type('Code from the app', '654321')
    press('Turn on')
    expect(await screen.findByText('new-client-id')).toBeTruthy()
    expect(screen.getByText('Someone just changed this setup. Look at it again.')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Continue' })).toBeTruthy()
  })
})

describe('without mail', () => {
  it('asks for a setup code from the platform administrator', async () => {
    await toStepOne('platform_no_mail')
    press('Continue')
    expect(screen.getByText(/This installation sends no email/)).toBeTruthy()
    noOtherOwnerIsAsked()
    type('Setup code', '246810')
    press('Continue')
    await screen.findByLabelText('Code from the app')
    expect(api.startCodeSetup).toHaveBeenCalledWith({ setup_code: '246810' })
    expect(api.requestEmailCode).not.toHaveBeenCalled()
  })

  it.each([
    ['address', /We cannot send a code to your address/],
    ['not_confirmed', /Your sign-in provider did not confirm a new sign-in/],
  ])('says why (%s)', async (reason, text) => {
    await toStepOne(`platform_${reason}`)
    press('Continue')
    expect(screen.getByText(text)).toBeTruthy()
    noOtherOwnerIsAsked()
  })
})

describe('a new phone', () => {
  beforeEach(() => {
    api.startNewPhone.mockResolvedValue({ secret: 'ABC', otpauth_uri: URI })
    api.confirmNewPhone.mockResolvedValue({ recovery_codes: CODES })
  })

  it('needs a recovery code and the emailed code, then returns to the turn-on', async () => {
    show('code_mail')
    press('Review')
    await screen.findByLabelText('Code from your authenticator app')
    press('Lost your phone?')
    expect(screen.getByText(/No recovery codes\? Ask your platform administrator/)).toBeTruthy()
    type('Recovery code', 'abcd1234efgh5678')
    press('Continue')
    await screen.findByLabelText(/Code sent to/)
    type(/Code sent to/, '123456')
    press('Continue')
    await screen.findByLabelText('Code from the app')
    expect(api.startNewPhone).toHaveBeenCalledWith({
      email_code: '123456',
      code: expect.stringMatching(/abcd/i),
    })
    type('Code from the app', '654321')
    press('Continue')
    await screen.findByText('aaaa-1111')
    // The recovery code turns nothing on.
    expect(api.turnOnDraft).not.toHaveBeenCalled()
    press('I saved them')
    expect(await screen.findByLabelText('Code from your authenticator app')).toBeTruthy()
  })

  it('takes a setup code instead when no mail can be sent', async () => {
    show('code_no_mail')
    press('Review')
    await screen.findByLabelText('Code from your authenticator app')
    press('Lost your phone?')
    type('Recovery code', 'abcd1234efgh5678')
    press('Continue')
    await screen.findByLabelText('Setup code')
    type('Setup code', '246810')
    press('Continue')
    await screen.findByLabelText('Code from the app')
    expect(api.startNewPhone).toHaveBeenCalledWith({
      setup_code: '246810',
      code: expect.stringMatching(/abcd/i),
    })
    expect(api.requestEmailCode).not.toHaveBeenCalled()
  })

  it('is offered after a setup code finds an authenticator already there', async () => {
    api.startCodeSetup.mockResolvedValue({ existing: true })
    await toStepOne('platform_no_mail')
    press('Continue')
    type('Setup code', '246810')
    press('Continue')
    await screen.findByLabelText('Code from the app')
    press('Lost your phone?')
    expect(screen.getByLabelText('Recovery code')).toBeTruthy()
  })

  it('is not offered to an account that has a password', async () => {
    show('code')
    press('Review')
    await screen.findByLabelText('Code from your authenticator app')
    expect(screen.queryByRole('button', { name: 'Lost your phone?' })).toBeNull()
  })
})

describe("a session of another organization's connection", () => {
  const way = 'platform_other_organization'
  const connection = (on: boolean) => ({
    id: 'c0',
    provider: 'entra_id',
    name: 'Microsoft',
    directory_id: draft.directory_id,
    client_id: draft.client_id,
    domains: [],
    on,
    set_by: 'platform' as const,
    can_sign_in: 1,
    members: 1,
    client_secret_expires_on: null,
  })
  const open = async (on: boolean[]) => {
    render(
      <OwnSignInSetup
        data={{ ...data(way), connections: on.map(connection) }}
        isOwner
        onChanged={onChanged}
      />
    )
    press('Review')
    await screen.findByText(draft.client_id)
  }

  it('takes no code: with a working connection it says to sign in with it', async () => {
    await open([true])
    expect(screen.getByText("Sign in with this organization's connection.")).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^(Continue|Turn on)$/ })).toBeNull()
    expect(screen.queryByLabelText(/code/i)).toBeNull()
  })

  it('takes no code: without one it names the ways this person has', async () => {
    await open([false])
    expect(
      screen.getByText(
        "Ask your platform administrator to set up this organization's sign-in. If you have a password or a Microsoft or Google sign-in of your own, sign in with that and continue here."
      )
    ).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^(Continue|Turn on)$/ })).toBeNull()
  })
})

describe('an authenticator the account already has', () => {
  const toCode = async () => {
    api.startCodeSetup.mockResolvedValue({ existing: true })
    await toStepOne()
    press('Continue')
    await screen.findByLabelText(/Code sent to/)
    type(/Code sent to/, '123456')
    press('Continue')
    await screen.findByLabelText('Code from the app')
  }
  const turnOn = () => {
    type('Code from the app', '654321')
    press('Turn on')
  }

  it('asks for its code, shows no key, and closes when the connection is on', async () => {
    api.turnOnDraft.mockResolvedValue({ connection: { id: 'c1' }, authenticator_activated: true })
    await toCode()
    expect(screen.getByRole('heading', { name: 'Enter your authenticator app code' })).toBeTruthy()
    expect(screen.queryByText('ABC')).toBeNull()
    turnOn()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(onChanged).toHaveBeenCalled()
  })

  it('says why the connection is not on, with no codes to save', async () => {
    api.turnOnDraft.mockResolvedValue({
      connection: null,
      authenticator_activated: true,
      refused: 'OTHER_DIRECTORY',
    })
    await toCode()
    turnOn()
    expect(
      await screen.findByText(
        'Your authenticator app is ready, but the connection is not on yet. Another directory is connected. Disconnect it first.'
      )
    ).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'The connection is not on yet' })).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/recovery codes/i)
    // The footer's button; the corner one is named Close too.
    fireEvent.click(screen.getAllByRole('button', { name: 'Close' })[0])
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(onChanged).toHaveBeenCalled()
  })

  it('offers the new phone steps to someone who lost the old one', async () => {
    await toCode()
    press('Lost your phone?')
    expect(screen.getByLabelText('Recovery code')).toBeTruthy()
  })
})

describe('a replacement', () => {
  const show = async (over: Partial<DraftReview>) => {
    api.getDraftReview.mockResolvedValue(review({ replaces: 'old-client-id', ...over }))
    render(<OwnSignInSetup data={data('code')} isOwner onChanged={onChanged} />)
    press('Review')
    await screen.findByText('old-client-id')
  }

  it('shows what the connection keeps', async () => {
    await show({
      kept: {
        domains: ['example.com', 'example.org'],
        auto_provision: true,
        role: 'member',
        on: true,
      },
      new_people: { domains: ['example.com'], role: 'member' },
    })
    expect(screen.getByText('Domains it lets in')).toBeTruthy()
    expect(screen.getByText('example.com, example.org')).toBeTruthy()
    expect(screen.getByText('Without an invitation')).toBeTruthy()
    expect(screen.getByText('Yes, as Member')).toBeTruthy()
    expect(screen.queryByText(/It is off now/)).toBeNull()
  })

  it('names Remediator, not its key', async () => {
    await show({
      kept: { domains: ['example.com'], auto_provision: true, role: 'remediator', on: true },
    })
    expect(screen.getByText('Yes, as Remediator')).toBeTruthy()
  })

  it('says that a connection that is off will be turned on', async () => {
    await show({ kept: { domains: [], auto_provision: false, role: 'viewer', on: false } })
    expect(screen.getByText('Any domain')).toBeTruthy()
    expect(screen.getByText('No')).toBeTruthy()
    expect(screen.getByText('It is off now. Turning on switches it on.')).toBeTruthy()
  })
})
