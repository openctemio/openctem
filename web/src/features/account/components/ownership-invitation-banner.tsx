'use client'

import { useEffect, useState } from 'react'
import { usePathname } from 'next/navigation'
import { Building2 } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

import { useOwnershipInvitations } from '../api/use-ownership-invitations'

export const OWNERSHIP_INVITATIONS_HREF = '/ownership-invitations'
/** The account page that lists the waiting organizations itself. */
const ORGANIZATIONS_HUB_HREF = '/account/organizations'
const DISMISS_KEY = 'openctem:ownership-banner-later'

/** The invitations the person put off in this browser session ("Later"). */
function readDismissed(): string {
  try {
    return sessionStorage.getItem(DISMISS_KEY) ?? ''
  } catch {
    return ''
  }
}

/**
 * Tells a signed-in account, wherever it lands (the organization shell, or the
 * account shell of a person with no organization), that an organization is waiting for it to accept
 * ownership (API docs: architecture/organization-ownership-invitations.md).
 * The invitation email is the only other pointer, and an installation without
 * email never sends it. Hidden where the invitations are listed already (the
 * invitations page and the account's Organizations page) and when there is
 * nothing to answer; the decision happens on that page (with step-up).
 */
export function OwnershipInvitationBanner({
  className,
  enabled = true,
}: {
  className?: string
  /** False while the browser has no session that can read the list yet. */
  enabled?: boolean
}) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const { invitations } = useOwnershipInvitations(enabled)
  // "Later" hides the notice for this browser session only; a different set of
  // waiting invitations shows it again, and the invitation itself stays open.
  const signature = invitations.map((i) => i.id).join(',')
  const [dismissed, setDismissed] = useState('')
  useEffect(() => {
    setDismissed(readDismissed())
  }, [])
  if (
    invitations.length === 0 ||
    pathname === OWNERSHIP_INVITATIONS_HREF ||
    pathname === ORGANIZATIONS_HUB_HREF ||
    (signature !== '' && dismissed === signature)
  )
    return null

  const text =
    invitations.length === 1
      ? t(
          'account.ownershipInvitations.banner.one',
          'A platform administrator created {name} for you. You become its owner when you accept.',
          { name: invitations[0].organization_name }
        )
      : t(
          'account.ownershipInvitations.banner.many',
          '{count} organizations created for you are waiting for you to accept ownership.',
          { count: invitations.length }
        )

  return (
    <div
      role="status"
      data-testid="ownership-invitation-banner"
      className={cn(
        'flex flex-col gap-2 rounded-md border border-info/40 bg-info/10 px-3 py-2 text-sm sm:flex-row sm:items-center',
        className
      )}
    >
      <div className="flex min-w-0 flex-1 items-start gap-3">
        <Building2 className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <p className="min-w-0 max-w-none flex-1 break-words">{text}</p>
      </div>
      <div className="flex items-center gap-2 self-start sm:self-auto">
        <Button asChild size="sm" variant="outline">
          <Link href={OWNERSHIP_INVITATIONS_HREF}>
            {t('account.ownershipInvitations.banner.review', 'Review invitation')}
          </Link>
        </Button>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => {
            try {
              sessionStorage.setItem(DISMISS_KEY, signature)
            } catch {
              // Storage blocked: the notice hides until the page reloads.
            }
            setDismissed(signature)
          }}
        >
          {t('account.ownershipInvitations.banner.later', 'Later')}
        </Button>
      </div>
    </div>
  )
}
