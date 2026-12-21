'use client'

import { useState } from 'react'
import { Building2, Check, Loader2, X } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { EntryActions, EntryCard, EntryHeader } from '@/components/entry'
import { OrgAvatar } from '@/components/layout/org-avatar'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError } from '@/lib/api/error-handler'
import { RelativeTime } from '@/features/shared/components/relative-time'
import {
  acceptOwnershipInvitation,
  declineOwnershipInvitation,
  useOwnershipInvitations,
  type OwnershipInvitation,
} from '../api/use-ownership-invitations'
import { EmptyState } from '@/features/shared/components/empty-state'
import { SettingsBlock, SettingsSection } from '@/features/shared'

/**
 * The list of organizations a platform administrator created for this
 * account, waiting for it to accept ownership, with Accept and Decline.
 * Accepting asks for a recent sign-in. Nothing changes until the person
 * accepts; declining leaves the organization to the administrator.
 *
 * It holds nothing of an organization: `onAccepted` opens the accepted
 * organization, and each surface brings its own way (the organization
 * switcher inside an organization, the account session's own call on the
 * account pages). `hideWhenEmpty` shows it only when there is something to
 * answer.
 */
export function OwnershipInvitationsList({
  hideWhenEmpty = false,
  surface = 'card',
  onAccepted,
}: {
  hideWhenEmpty?: boolean
  /**
   * `entry`: the page's own card on /ownership-invitations (title is the
   * page's h1). `section`: a flat section of an account page.
   */
  surface?: 'card' | 'entry' | 'section'
  /** Called after the API accepted: open the organization. */
  onAccepted: (invitation: OwnershipInvitation) => Promise<void> | void
}) {
  const { t } = useTranslation()
  const { invitations, isLoading, mutate } = useOwnershipInvitations()
  const [busy, setBusy] = useState<string | null>(null)
  const [declining, setDeclining] = useState<OwnershipInvitation | null>(null)
  // Accepted here: the row stays and says so with a way to open the
  // organization, instead of still offering Accept and Decline until a reload
  // (or vanishing when the organization does not open at once).
  const [owned, setOwned] = useState<OwnershipInvitation[]>([])
  const ownedIds = new Set(owned.map((inv) => inv.id))
  const rows = [...owned, ...invitations.filter((inv) => !ownedIds.has(inv.id))]

  if (hideWhenEmpty && (isLoading || rows.length === 0)) return null

  const open = async (inv: OwnershipInvitation) => {
    setBusy(inv.id)
    try {
      await onAccepted(inv)
    } finally {
      setBusy(null)
    }
  }

  const accept = async (inv: OwnershipInvitation) => {
    setBusy(inv.id)
    try {
      await acceptOwnershipInvitation(inv.id)
      setOwned((list) => [...list.filter((o) => o.id !== inv.id), inv])
      void mutate()
      toast.success(
        t('account.ownershipInvitations.accepted', 'You now own {name}', {
          name: inv.organization_name,
        })
      )
      await onAccepted(inv)
    } catch (err) {
      toast.error(acceptErrorText(err, t))
      // A refused invitation that is no longer valid leaves the list with
      // the reload (the API no longer offers it).
      void mutate()
    } finally {
      setBusy(null)
    }
  }

  const decline = async () => {
    if (!declining) return
    try {
      await declineOwnershipInvitation(declining.id)
      toast.success(t('account.ownershipInvitations.declined', 'Invitation declined'))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('account.ownershipInvitations.declineFailed', 'Could not decline the invitation')
      )
    } finally {
      void mutate()
    }
  }

  const entry = surface === 'entry'
  // One filled button per screen: Accept is the filled action only when it is
  // the one choice; with several invitations no row outranks another.
  const single = rows.length === 1
  // Once every row is accepted nothing is waiting any more: say what is true.
  const allOwned = rows.length > 0 && rows.every((inv) => ownedIds.has(inv.id))
  const title = allOwned
    ? t('account.ownershipInvitations.ownedTitle', 'Organizations you own')
    : t('account.ownershipInvitations.title', 'Organizations waiting for you')
  const description = allOwned
    ? t('account.ownershipInvitations.ownedDesc', 'You are the owner of these organizations.')
    : t(
        'account.ownershipInvitations.desc',
        'A platform administrator created these organizations for you. You become the owner only if you accept; you will be asked to confirm your identity.'
      )

  const body = isLoading ? (
    <Loader2 className="size-4 animate-spin text-muted-foreground" aria-hidden="true" />
  ) : rows.length === 0 ? (
    <EmptyState
      card={false}
      title={t('account.ownershipInvitations.empty', 'No invitations are waiting for you')}
    />
  ) : (
    <ul className="divide-y">
      {rows.map((inv) => (
        <li
          key={inv.id}
          className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
        >
          <div className="flex min-w-0 items-center gap-3">
            {entry ? (
              <OrgAvatar name={inv.organization_name} />
            ) : (
              <Building2 className="size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
            )}
            <div className="min-w-0">
              <p className={entry ? 'text-body truncate font-medium' : 'truncate font-medium'}>
                {inv.organization_name}
              </p>
              <p
                className={
                  entry ? 'text-cap text-muted-foreground' : 'text-sm text-muted-foreground'
                }
              >
                {ownedIds.has(inv.id) ? (
                  t('account.ownershipInvitations.owned', 'You own this organization')
                ) : (
                  <>
                    {t('account.ownershipInvitations.expires', 'Expires')}{' '}
                    <RelativeTime date={inv.expires_at} />
                  </>
                )}
              </p>
            </div>
          </div>
          {ownedIds.has(inv.id) ? (
            <Button
              size={entry ? undefined : 'sm'}
              variant={entry ? (single ? 'signal' : 'outline') : single ? 'default' : 'outline'}
              className={entry ? 'max-sm:w-full' : undefined}
              disabled={busy !== null}
              onClick={() => void open(inv)}
            >
              {busy === inv.id && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
              {t('account.ownershipInvitations.open', 'Open {name}', {
                name: inv.organization_name,
              })}
            </Button>
          ) : entry ? (
            <EntryActions layout="row" className="max-sm:w-full">
              <Button variant="outline" disabled={busy !== null} onClick={() => setDeclining(inv)}>
                {t('account.ownershipInvitations.decline', 'Decline')}
              </Button>
              <Button
                variant={single ? 'signal' : 'outline'}
                disabled={busy !== null}
                onClick={() => void accept(inv)}
              >
                {busy === inv.id && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
                {t('account.ownershipInvitations.accept', 'Accept and become owner')}
              </Button>
            </EntryActions>
          ) : (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() => setDeclining(inv)}
              >
                <X className="size-4" aria-hidden="true" />
                {t('account.ownershipInvitations.decline', 'Decline')}
              </Button>
              <Button
                size="sm"
                variant={single ? 'default' : 'outline'}
                disabled={busy !== null}
                onClick={() => void accept(inv)}
              >
                {busy === inv.id ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Check className="size-4" aria-hidden="true" />
                )}
                {t('account.ownershipInvitations.accept', 'Accept and become owner')}
              </Button>
            </div>
          )}
        </li>
      ))}
    </ul>
  )

  const confirm = (
    <ConfirmDialog
      open={declining !== null}
      onOpenChange={(open) => !open && setDeclining(null)}
      title={t('account.ownershipInvitations.declineTitle', 'Decline the invitation?')}
      desc={t(
        'account.ownershipInvitations.declineDesc',
        'You will not become the owner of {name}. The platform administrator decides what happens to it.',
        { name: declining?.organization_name ?? '' }
      )}
      confirmText={t('account.ownershipInvitations.decline', 'Decline')}
      destructive
      handleConfirm={decline}
    />
  )

  if (entry) {
    return (
      <EntryCard aria-busy={isLoading || undefined}>
        <EntryHeader title={title} description={description} />
        {body}
        {confirm}
      </EntryCard>
    )
  }

  if (surface === 'section') {
    return (
      <SettingsSection framed id="ownership-invitations" title={title} description={description}>
        <SettingsBlock>{body}</SettingsBlock>
        {confirm}
      </SettingsSection>
    )
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent>{body}</CardContent>
      {confirm}
    </Card>
  )
}

/**
 * Why an acceptance failed, in one translated sentence: an invitation that is
 * no longer valid says so (and why, when the organization already has an
 * owner) instead of the server's words or nothing at all.
 */
export function acceptErrorText(
  err: unknown,
  t: (key: string, fallback?: string) => string
): string {
  if (err instanceof ApiClientError) {
    if (err.code === 'OWNER_INVITATION_ORGANIZATION_OWNED')
      return t(
        'account.ownershipInvitations.alreadyOwned',
        'This invitation is no longer valid: the organization already has an owner.'
      )
    if (err.statusCode === 404)
      return t('account.ownershipInvitations.noLongerValid', 'This invitation is no longer valid.')
  }
  return err instanceof Error && err.message
    ? err.message
    : t('account.ownershipInvitations.acceptFailed', 'Could not accept the invitation')
}
