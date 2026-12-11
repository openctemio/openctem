'use client'

import { useEffect, useState } from 'react'
import { navigateAfterSessionChange } from '@/lib/session-navigation'

import { useTenant } from '@/context/tenant-provider'
import { OwnershipInvitationsList } from './ownership-invitations-list'

/**
 * Organizations waiting for this account to accept ownership, where the
 * organization context is mounted (inside an organization, and on
 * /ownership-invitations). After accepting, the organization is opened once
 * it is in the account's list, through the organization switcher's own call.
 * The account pages use the list directly with the account session's call.
 */
export function OwnershipInvitationsCard({
  hideWhenEmpty = false,
  surface = 'card',
}: {
  hideWhenEmpty?: boolean
  /** `entry`: the page's own card on /ownership-invitations (title is the page's h1). */
  surface?: 'card' | 'entry'
}) {
  const { tenants, refreshTenants, switchTeam } = useTenant()
  const [openNext, setOpenNext] = useState<string | null>(null)
  useEffect(() => {
    if (!openNext || !tenants.some((m) => m.id === openNext)) return
    setOpenNext(null)
    void switchTeam(openNext).then(
      () => navigateAfterSessionChange('/', { replace: true }),
      () => window.location.reload()
    )
  }, [openNext, tenants, switchTeam])

  return (
    <OwnershipInvitationsList
      hideWhenEmpty={hideWhenEmpty}
      surface={surface}
      onAccepted={async (inv) => {
        setOpenNext(inv.organization_id)
        await refreshTenants()
      }}
    />
  )
}
