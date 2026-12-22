'use client'

import { useTranslation } from '@/context/i18n-provider'
import { openOwnedOrganization } from './open-owned-organization'
import { OwnershipInvitationsList } from './ownership-invitations-list'

/**
 * Organizations waiting for this account to accept ownership, on
 * /ownership-invitations and inside an organization. The accepted organization
 * is opened with the account session's own call (see openOwnedOrganization),
 * so Open never depends on a cached organization list.
 */
export function OwnershipInvitationsCard({
  hideWhenEmpty = false,
  surface = 'card',
}: {
  hideWhenEmpty?: boolean
  /** `entry`: the page's own card on /ownership-invitations (title is the page's h1). */
  surface?: 'card' | 'entry'
}) {
  const { t } = useTranslation()
  return (
    <OwnershipInvitationsList
      hideWhenEmpty={hideWhenEmpty}
      surface={surface}
      onAccepted={(inv) => openOwnedOrganization(inv, t)}
    />
  )
}
