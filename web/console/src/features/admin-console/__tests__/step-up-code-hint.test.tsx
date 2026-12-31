/**
 * The authenticator code is left out of a form only while the API really
 * accepts the request without one: inside the step-up window the session
 * answer names (step_up_until), on a form whose route rides that window. A
 * refusal brings the field back and keeps everything typed (study 915,
 * section 9, test 12).
 */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { adminFetch, setAdminStepUpPrompt } from '@console/lib/admin-api/client'
import { AdminConfirmDialog } from '../components/admin-confirm-dialog'
import { ScanPolicyForm } from '../components/scan-policy-form'

const REASON = 'Reason'
const CODE = 'Code from your authenticator app'
const TYPED = 'Quarterly review of the approval rule'

const fetchMock = vi.fn()
const prompt = vi.fn(async () => null)
let stepUpUntil: string | undefined
let writes: { headers: Record<string, string>; body: Record<string, unknown> }[]
let refuseWrites: boolean

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  stepUpUntil = new Date(Date.now() + 4 * 60_000).toISOString()
  writes = []
  refuseWrites = false
  prompt.mockClear()
  setAdminStepUpPrompt(prompt)
  fetchMock.mockReset()
  fetchMock.mockImplementation(async (url: string, init: RequestInit = {}) => {
    if (url.endsWith('/auth/validate'))
      return json(200, { id: 'a1', ...(stepUpUntil ? { step_up_until: stepUpUntil } : {}) })
    if (init.method === 'PUT') {
      const headers = init.headers as Record<string, string>
      writes.push({ headers, body: JSON.parse(String(init.body)) })
      if (refuseWrites && !headers['X-Admin-Step-Up'])
        return json(401, {
          code: 'ADMIN_STEP_UP_REQUIRED',
          message: 'Confirm this action with a fresh code from your authenticator',
        })
      return json(200, {})
    }
    return json(200, { totp_allowed: true, webauthn_enabled: false, authenticators: [] })
  })
  vi.stubGlobal('fetch', fetchMock)
})

const Fresh = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)

async function openPolicyForm() {
  const user = userEvent.setup()
  render(
    <Fresh>
      <ScanPolicyForm
        title="Platform default"
        description="d"
        value="tenant_controlled"
        canEdit
        onSave={async (policy, reason, code) => {
          await adminFetch('/settings/scan-approval', {
            method: 'PUT',
            body: { policy, reason, totp_code: code },
          })
        }}
      />
    </Fresh>
  )
  await user.click(screen.getByLabelText(/^Strict/))
  await user.click(screen.getByRole('button', { name: 'Save changes' }))
  await screen.findByLabelText(REASON)
  return user
}

describe('the authenticator code inside the step-up window', () => {
  it('is not asked for, and no code is sent', async () => {
    const user = await openPolicyForm()
    await waitFor(() => expect(screen.queryByLabelText(CODE)).toBeNull())
    await user.type(screen.getByLabelText(REASON), TYPED)
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(writes).toHaveLength(1))
    expect(writes[0].headers['X-Admin-Step-Up']).toBeUndefined()
    expect(writes[0].body).not.toHaveProperty('totp_code')
    expect(writes[0].body.reason).toBe(TYPED)
  })

  it('comes back on a refusal, with everything typed still there', async () => {
    refuseWrites = true
    const user = await openPolicyForm()
    await waitFor(() => expect(screen.queryByLabelText(CODE)).toBeNull())
    await user.type(screen.getByLabelText(REASON), TYPED)
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    const code = await screen.findByLabelText(CODE)
    expect(screen.getByLabelText(REASON)).toHaveValue(TYPED)
    // The form owns the refusal: no second dialog opens over it.
    expect(prompt).not.toHaveBeenCalled()
    await user.type(code, '123456')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(writes).toHaveLength(2))
    expect(writes[1].headers['X-Admin-Step-Up']).toBe('123456')
    expect(writes[1].body.reason).toBe(TYPED)
  })

  it('is asked for when the window is closed or over', async () => {
    stepUpUntil = new Date(Date.now() - 1000).toISOString()
    await openPolicyForm()
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    expect(screen.getByLabelText(CODE)).toBeInTheDocument()
  })

  it('is always asked for by a confirmation that does not ride the window', async () => {
    render(
      <Fresh>
        <AdminConfirmDialog
          open
          onOpenChange={() => {}}
          title="Delete"
          description="d"
          confirmLabel="Delete now"
          reasonPlaceholder="why"
          requireCode
          onConfirm={async () => {}}
        />
      </Fresh>
    )
    await new Promise((r) => setTimeout(r, 30))
    expect(screen.getByLabelText(CODE)).toBeInTheDocument()
  })
})
