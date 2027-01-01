import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

import { OwnSignInSetup } from '../draft-setup'
import type { Draft, DraftReview } from '../types'

const api = vi.hoisted(() => ({
  createDraft: vi.fn(),
  updateDraft: vi.fn(),
  discardDraft: vi.fn(),
  getDraftReview: vi.fn(),
  sendBackDraft: vi.fn(),
  turnOnDraft: vi.fn(),
  start: vi.fn(),
}))
vi.mock('../api', () => ({
  ...api,
  // The window and the polling are the shared test's own (lib/sign-in-test).
  useDraftTest: (save: () => Promise<Draft>) => ({
    phase: 'idle',
    result: null,
    cancel: () => {},
    start: async () => {
      const saved = await save()
      await api.start(saved.id, saved.revision)
      return 'started'
    },
  }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example Corp' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ name: 'Sam Lee' }) }))
vi.mock('../use-web-return-address', () => ({
  useWebReturnAddress: (provider: string) => `http://localhost:3000/auth/sso/callback/${provider}`,
}))

const DIR = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const CID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'

const passed = {
  status: 'passed',
  by: 'Minh Pham',
  account: 'minh.pham@example.com',
  workspace_domain: null,
  at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
}
const draft = (over: Partial<Draft> = {}): Draft => ({
  id: 'd1',
  provider: 'entra_id',
  client_id: CID,
  directory_id: DIR,
  client_secret_expires_on: null,
  revision: 3,
  state: 'tested',
  prepared_by: 'Minh Pham',
  prepared_at: new Date().toISOString(),
  test: passed,
  sent_back_at: null,
  replaces_connection_id: null,
  ...over,
})
const review = (over: Partial<DraftReview> = {}): DraftReview => ({
  provider: 'entra_id',
  client_id: CID,
  directory_id: DIR,
  revision: 3,
  prepared_by: { name: 'Minh Pham', role: 'admin' },
  prepared_at: new Date().toISOString(),
  test: passed,
  replaces: null,
  members: 42,
  sso_required: false,
  new_people: { domains: [], role: '' },
  seen: 'abc',
  ...over,
})

const onChanged = vi.fn()
function show({
  drafts = [draft()],
  owner = true,
  way = 'code',
  allowed = true,
}: { drafts?: Draft[]; owner?: boolean; way?: string; allowed?: boolean } = {}) {
  return render(
    <OwnSignInSetup
      data={{
        setup: { allowed, reason: allowed ? null : 'set_by_platform', locked: null },
        drafts,
        connections: [],
        return_addresses: {
          entra_id: 'http://localhost:3000/auth/sso/callback/entra_id',
          google_workspace: 'http://localhost:3000/auth/sso/callback/google_workspace',
        },
        turn_on: owner ? { way } : undefined,
      }}
      isOwner={owner}
      onChanged={onChanged}
    />
  )
}

const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
const value = (label: string | RegExp) => (screen.getByLabelText(label) as HTMLInputElement).value
const refuse = (code: string, status = 409, details?: Record<string, unknown>) =>
  new ApiClientError('server words', code, status, details)

beforeEach(() => {
  vi.resetAllMocks()
  api.getDraftReview.mockResolvedValue(review())
})

describe('the rows', () => {
  it('asks the owner to approve what someone else prepared', () => {
    show()
    expect(screen.getByText('Waiting for your approval')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Review' })).toBeTruthy()
  })

  it('shows the administrator that it waits for an owner', () => {
    show({ owner: false })
    expect(screen.getByText('Waiting for an owner')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Review' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Edit' })).toBeTruthy()
  })

  it('offers only discard when the platform sets sign-in', () => {
    show({ allowed: false })
    expect(screen.queryByRole('button', { name: /review|edit|set up|prepare/i })).toBeNull()
    expect(screen.getByRole('button', { name: 'Discard' })).toBeTruthy()
  })

  it('offers to set up the provider that has no draft, by kind', () => {
    show({ drafts: [] })
    press('Set up')
    expect(screen.getByRole('radio', { name: /Microsoft, with your own app/ })).toBeTruthy()
    expect(screen.getByRole('radio', { name: /Google Workspace/ })).toBeTruthy()
    press('Continue')
    expect(screen.getByLabelText('Directory (tenant) ID')).toBeTruthy()
  })

  it('discards after a confirmation, at the revision shown', async () => {
    api.discardDraft.mockResolvedValue(undefined)
    show()
    press('Discard')
    fireEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Discard' })
    )
    await waitFor(() => expect(api.discardDraft).toHaveBeenCalledWith('d1', 3))
    await waitFor(() => expect(onChanged).toHaveBeenCalled())
  })
})

describe('turning on', () => {
  const code = async (digits = '123456') => {
    press('Review')
    await screen.findByText('Turn on this Microsoft connection?')
    await screen.findByLabelText('Code from your authenticator app')
    type('Code from your authenticator app', digits)
  }

  it('sends what was seen with the code', async () => {
    api.turnOnDraft.mockResolvedValue({})
    show()
    await code()
    press('Turn on')
    await waitFor(() =>
      expect(api.turnOnDraft).toHaveBeenCalledWith('d1', {
        revision: 3,
        seen: 'abc',
        totp: '123456',
      })
    )
    await waitFor(() => expect(onChanged).toHaveBeenCalled())
  })

  it('reads the review again and empties the code when the setup changed', async () => {
    api.turnOnDraft.mockRejectedValue(refuse('DRAFT_CHANGED'))
    show()
    await code()
    press('Turn on')
    expect(
      await screen.findByText('Someone just changed this setup. Look at it again.')
    ).toBeTruthy()
    expect(api.getDraftReview).toHaveBeenCalledTimes(2)
    expect(value('Code from your authenticator app')).toBe('')
  })

  it.each([
    ['TEST_NEEDED', /Test this setup first/],
    ['CLIENT_SECRET_EXPIRED', /The client secret has expired/],
    ['OTHER_DIRECTORY', /Another directory is connected/],
    ['SSO_CHANGE_WAITING', /proposed a change too/],
    ['SSO_LOCKED', /Locked by your platform administrator/],
  ])('says why it was refused: %s', async (refusal, words) => {
    api.turnOnDraft.mockRejectedValue(refuse(refusal))
    show()
    await code()
    press('Turn on')
    expect(await screen.findByText(words)).toBeTruthy()
  })

  it('reloads the page for a setup that is gone (an old tab)', async () => {
    api.turnOnDraft.mockRejectedValue(refuse('NOT_FOUND', 404))
    show()
    await code()
    press('Turn on')
    await waitFor(() => expect(onChanged).toHaveBeenCalled())
  })

  it('asks for an authenticator first when the owner has none', async () => {
    show({ way: 'set_up' })
    press('Review')
    expect(screen.getByText('Set up two-factor authentication first')).toBeTruthy()
    const link = screen.getByRole('link', { name: 'Set up' })
    expect(link.getAttribute('href')).toContain('/two-factor-setup?next=')
    // The long text scrolls in the body, so the title is laid out beside the close button.
    expect(
      screen
        .getByText(/needs a code from your authenticator app/)
        .closest('[data-slot="dialog-body"]')
    ).toBeTruthy()
    expect(api.turnOnDraft).not.toHaveBeenCalled()
  })

  it('warns who will decide who enters, and names a former preparer', async () => {
    api.getDraftReview.mockResolvedValue(review({ prepared_by: { name: '', role: '' } }))
    show()
    press('Review')
    expect(await screen.findByText(/will decide who enters Example Corp/)).toBeTruthy()
    expect(screen.getByText(/a former member/)).toBeTruthy()
    expect(screen.getByText('Only with an invitation.')).toBeTruthy()
  })

  it('keeps the test with my own account apart from the address', async () => {
    api.getDraftReview.mockResolvedValue(review({ test: null }))
    show()
    press('Review')
    const test = await screen.findByRole('button', { name: 'Test with my own account' })
    expect(test.parentElement?.textContent).toBe('Test with my own account')
  })

  it('sends back without a code', async () => {
    api.sendBackDraft.mockResolvedValue(draft())
    show()
    press('Review')
    await screen.findByLabelText('Code from your authenticator app')
    press('Send back')
    await waitFor(() => expect(api.sendBackDraft).toHaveBeenCalledWith('d1', 3))
  })
})

describe('preparing', () => {
  const open = () => {
    show({ drafts: [] })
    press('Set up')
    press('Continue')
  }
  const fill = () => {
    type('Directory (tenant) ID', DIR)
    type('Client ID', CID)
    type('Client secret', 'the-secret')
  }
  const save = () => press('Save and test')

  it('saves, then tests the revision saved', async () => {
    api.createDraft.mockResolvedValue(draft({ id: 'd2', revision: 1 }))
    open()
    expect(screen.getByRole('button', { name: 'Save and test' })).toHaveProperty('disabled', true)
    fill()
    save()
    await waitFor(() => expect(api.start).toHaveBeenCalledWith('d2', 1))
    expect(api.createDraft).toHaveBeenCalledWith('entra_id', {
      client_id: CID,
      directory_id: DIR,
      client_secret: 'the-secret',
    })
  })

  it('opens the setup that is already being prepared', async () => {
    api.createDraft.mockRejectedValue(refuse('DRAFT_EXISTS', 409, { draft_id: 'd1' }))
    open()
    fill()
    save()
    expect(
      await screen.findByText('A setup for this provider is already being prepared.')
    ).toBeTruthy()
    expect(onChanged).toHaveBeenCalled()
  })

  it.each([
    ['DRAFT_CHANGED', 409, 'Someone just changed this setup. Look at it again.'],
    ['VALIDATION_FAILED', 400, 'server words'],
    ['SET_BY_PLATFORM_ADMINISTRATOR', 403, /Set by your platform administrator/],
  ])('keeps what was typed, but the secret, after %s', async (refusal, status, words) => {
    api.createDraft.mockRejectedValue(refuse(refusal, status))
    open()
    fill()
    save()
    expect(await screen.findByText(words)).toBeTruthy()
    expect(value('Directory (tenant) ID')).toBe(DIR)
    expect(value('Client ID')).toBe(CID)
    expect(value('Client secret')).toBe('')
  })

  it('needs no secret again when the ids did not change', async () => {
    api.updateDraft.mockResolvedValue(draft({ revision: 4 }))
    show({ owner: false })
    press('Edit')
    save()
    await waitFor(() =>
      expect(api.updateDraft).toHaveBeenCalledWith('d1', 3, {
        client_id: CID,
        directory_id: DIR,
      })
    )
  })

  it('fills the fields from a pasted reply and keeps a secret out', () => {
    open()
    fireEvent.paste(screen.getByLabelText('Directory (tenant) ID'), {
      clipboardData: {
        getData: () =>
          `Directory (tenant) ID: ${DIR}\nApplication (client) ID: ${CID}\nValue: Qx8~do-not-keep`,
      },
    })
    expect(value('Directory (tenant) ID')).toBe(DIR)
    expect(value('Client ID')).toBe(CID)
    expect(value('Client secret')).toBe('')
    expect(screen.getByText(/The reply contains the secret/)).toBeTruthy()
    expect(document.body.innerHTML).not.toContain('do-not-keep')
  })

  it('says when the secret field holds the Secret ID', () => {
    open()
    type('Client secret', DIR)
    expect(screen.getByText(/This is the Secret ID, not the secret/)).toBeTruthy()
  })
})
