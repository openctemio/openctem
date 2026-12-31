/**
 * The reason of a change starts with the reason typed to unlock the session,
 * and can be edited. A reason the organization sees is never filled in
 * (study 915, section 5).
 */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { adminElevate, adminEndElevation } from '../api/use-admin-session'
import { AdminConfirmDialog } from '../components/admin-confirm-dialog'

const UNLOCK = 'Rotating the content packs, change 912'
const until = new Date(Date.now() + 30 * 60_000).toISOString()
const fetchMock = vi.fn()
let elevatedUntil: string | undefined

const json = (body: unknown) =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })

beforeEach(async () => {
  elevatedUntil = until
  fetchMock.mockReset()
  fetchMock.mockImplementation(async (url: string, init: RequestInit = {}) => {
    if (url.endsWith('/auth/elevate'))
      return init.method === 'DELETE'
        ? new Response(null, { status: 204 })
        : json({ role: 'platform_owner', elevated_until: until })
    if (url.endsWith('/auth/validate'))
      return json({ id: 'a1', ...(elevatedUntil ? { elevated_until: elevatedUntil } : {}) })
    return json({ totp_allowed: true, webauthn_enabled: false, authenticators: [] })
  })
  vi.stubGlobal('fetch', fetchMock)
  await adminElevate('platform_owner', 30, UNLOCK, '123456')
})

const Fresh = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)

function dialog(props: { fillReason?: boolean; organizationSees?: boolean }) {
  render(
    <Fresh>
      <AdminConfirmDialog
        open
        onOpenChange={() => {}}
        title="Revoke pack"
        description="d"
        confirmLabel="Revoke"
        reasonPlaceholder="why"
        onConfirm={async () => {}}
        {...props}
      />
    </Fresh>
  )
  return screen.getByLabelText('Reason')
}

describe('the unlock reason in a change', () => {
  it('fills the reason, which stays editable', async () => {
    const reason = dialog({ fillReason: true })
    await waitFor(() => expect(reason).toHaveValue(UNLOCK))
    await userEvent.type(reason, ' today')
    expect(reason).toHaveValue(`${UNLOCK} today`)
  })

  it('is never put in a reason the organization sees', async () => {
    const reason = dialog({ fillReason: true, organizationSees: true })
    await new Promise((r) => setTimeout(r, 30))
    expect(reason).toHaveValue('')
  })

  it('is not put in a confirmation that does not ask for it', async () => {
    const reason = dialog({})
    await new Promise((r) => setTimeout(r, 30))
    expect(reason).toHaveValue('')
  })

  it('is gone once that unlock is over', async () => {
    elevatedUntil = undefined
    const reason = dialog({ fillReason: true })
    await new Promise((r) => setTimeout(r, 30))
    expect(reason).toHaveValue('')
  })

  it('is forgotten when the elevation is ended', async () => {
    await adminEndElevation()
    const reason = dialog({ fillReason: true })
    await new Promise((r) => setTimeout(r, 30))
    expect(reason).toHaveValue('')
  })
})
