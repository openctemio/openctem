'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { Lock, ShieldCheck } from 'lucide-react'
import { EmptyState, ErrorState, PageStack } from '@/features/shared'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTenant } from '@/context/tenant-provider'
import {
  decideSSOChange,
  useSSOChanges,
  type SSOChange,
  type SSOChangeLock,
} from '../api/use-sso-changes'
import { useOrganizationSSO } from '@/features/organization-sso/api/use-organization-sso'
import { changeSummary } from '../lib/change-summary'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateTime } from '@/lib/app-locale'

const kindLabel: Record<SSOChange['kind'], { key: string; fallback: string }> = {
  saml_config: { key: 'settings.ssoApprovals.kind.samlConfig', fallback: 'SAML configuration' },
  idp_create: { key: 'settings.ssoApprovals.kind.idpCreate', fallback: 'New identity provider' },
  idp_update: {
    key: 'settings.ssoApprovals.kind.idpUpdate',
    fallback: 'Identity provider change',
  },
  domain_jit: { key: 'settings.ssoApprovals.kind.domainJit', fallback: 'New people on a domain' },
}

function LockedNotice({ lock }: { lock: SSOChangeLock }) {
  const { t } = useTranslation()
  return (
    <Alert>
      <Lock className="size-4" />
      <AlertTitle>
        {t('settings.ssoApprovals.locked', 'Locked by your platform administrator')}
      </AlertTitle>
      <AlertDescription className="space-y-2 break-words">
        <p>
          {t(
            'settings.ssoApprovals.lockedWhat',
            'Since {at}. Nobody can add, change or turn on a sign-in connection until it is unlocked. People who leave are not removed automatically while sign-in is locked.',
            { at: formatDateTime(new Date(lock.at)) }
          )}
        </p>
        <p>
          {t('settings.ssoApprovals.lockedReason', 'Reason: {reason}', { reason: lock.reason })}
        </p>
      </AlertDescription>
    </Alert>
  )
}

/** A change that was closed with its connection: what it was, when and why. */
function ClosedChange({ change }: { change: SSOChange }) {
  const { t, locale } = useTranslation()
  const at = change.decided_at ? formatDateTime(new Date(change.decided_at)) : ''
  const setup = useOrganizationSSO().data?.setup
  const again = !!setup?.allowed && !setup.locked
  return (
    <Card data-testid="sso-change-closed">
      <CardHeader>
        <CardTitle>
          {kindLabel[change.kind]
            ? t(kindLabel[change.kind].key, kindLabel[change.kind].fallback)
            : change.kind}
        </CardTitle>
        <CardDescription>
          {change.closed_reason === 'connection_removed'
            ? t(
                'settings.ssoApprovals.closedRemoved',
                'Closed on {at} because the connection was removed. You can no longer approve it.',
                { at }
              )
            : again
              ? t(
                  'settings.ssoApprovals.closedTurnedOffOwn',
                  'Closed on {at} because the connection was turned off. Prepare and test it again to turn it on.',
                  { at }
                )
              : t(
                  'settings.ssoApprovals.closedTurnedOff',
                  'Closed on {at} because the connection was turned off. You can no longer approve it. If you still need it, ask your platform administrator to propose it again.',
                  { at }
                )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <p className="text-sm break-words">{changeSummary(t, locale, change)}</p>
      </CardContent>
    </Card>
  )
}

function ChangeCard({
  change,
  locked,
  onDecided,
}: {
  change: SSOChange
  /** Approving is refused; rejecting still works. */
  locked: boolean
  onDecided: () => void
}) {
  const { t, locale } = useTranslation()
  const { currentTenant } = useTenant()
  const [confirm, setConfirm] = useState<'approve' | 'reject' | null>(null)
  const [busy, setBusy] = useState(false)

  const decide = async (decision: 'approve' | 'reject') => {
    if (!currentTenant) return
    setBusy(true)
    try {
      await decideSSOChange(currentTenant.id, change.id, decision)
      toast.success(
        decision === 'approve'
          ? t('settings.ssoApprovals.applied', 'SSO change applied')
          : t('settings.ssoApprovals.rejected', 'SSO change rejected')
      )
      setConfirm(null)
      onDecided()
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t('settings.ssoApprovals.decideFailed', 'Failed to decide the SSO change')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {kindLabel[change.kind]
            ? t(kindLabel[change.kind].key, kindLabel[change.kind].fallback)
            : change.kind}
        </CardTitle>
        <CardDescription>
          {t(
            'settings.ssoApprovals.proposedBy',
            'Proposed by {who} on {created}. Expires {expires}.',
            {
              who:
                change.requested_by ||
                t('settings.ssoApprovals.platformAdmin', 'a platform administrator'),
              created: formatDateTime(new Date(change.created_at)),
              expires: formatDateTime(new Date(change.expires_at)),
            }
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm break-words">{changeSummary(t, locale, change)}</p>
        {change.certificate_sha256 && (
          <div className="space-y-1">
            <p className="text-muted-foreground text-xs">
              {t(
                'settings.ssoApprovals.certificate',
                'IdP signing certificate SHA-256 (compare with your identity provider)'
              )}
            </p>
            <code className="bg-muted block rounded px-2 py-1 text-xs break-all">
              {change.certificate_sha256}
            </code>
          </div>
        )}
        <details>
          <summary className="text-muted-foreground cursor-pointer text-xs">
            {t('settings.ssoApprovals.payload', 'Proposed configuration')}
          </summary>
          <pre className="bg-muted mt-2 max-h-64 overflow-auto rounded p-2 text-xs">
            {JSON.stringify(change.payload, null, 2)}
          </pre>
        </details>
        <div className="flex gap-2">
          <Button size="sm" onClick={() => setConfirm('approve')} disabled={busy || locked}>
            {t('confirm.ssoChange.approve', 'Approve')}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setConfirm('reject')} disabled={busy}>
            {t('confirm.reject', 'Reject')}
          </Button>
        </div>
      </CardContent>
      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={
          confirm === 'approve'
            ? t('confirm.ssoChange.approveTitle', 'Apply this SSO change?')
            : t('confirm.ssoChange.rejectTitle', 'Reject this SSO change?')
        }
        desc={
          confirm === 'approve'
            ? t(
                'confirm.ssoChange.approveDesc',
                'It changes who can sign in to this organization. Approve only a change you expected and whose identity provider you recognize.'
              )
            : t(
                'confirm.ssoChange.rejectDesc',
                'The proposed change is discarded; the current sign-in configuration stays as it is.'
              )
        }
        confirmText={
          confirm === 'approve'
            ? t('confirm.ssoChange.approve', 'Approve')
            : t('confirm.reject', 'Reject')
        }
        destructive={confirm === 'reject'}
        isLoading={busy}
        handleConfirm={() => confirm && void decide(confirm)}
      />
    </Card>
  )
}

/**
 * SSO changes a platform administrator proposed for this organization, with
 * approve/reject for the owner. None takes effect until an owner approves it.
 */
export function SSOChangeApprovals({ canDecide }: { canDecide: boolean }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useSSOChanges({ enabled: canDecide })

  if (!canDecide) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title={t('settings.ssoApprovals.ownersOnly', 'Owners only')}
        description={t(
          'settings.ssoApprovals.ownersOnlyDescription',
          'SSO changes proposed by the platform administrator are approved or rejected by an owner of this organization.'
        )}
      />
    )
  }
  if (isLoading) return <Skeleton className="h-40 w-full" />
  if (error) {
    return (
      <ErrorState
        title={t('settings.ssoApprovals.errorTitle', 'SSO changes')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  const changes = data?.changes ?? []
  const closed = data?.closed ?? []
  const lock = data?.lock
  if (changes.length === 0 && closed.length === 0 && !lock) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title={t('settings.ssoApprovals.emptyTitle', 'Nothing to approve')}
        description={t(
          'settings.ssoApprovals.emptyDescription',
          'There are no SSO changes waiting for your approval.'
        )}
      />
    )
  }
  return (
    <PageStack>
      {lock && <LockedNotice lock={lock} />}
      {changes.map((c) => (
        <ChangeCard
          key={c.id}
          change={c}
          // A domain's new people is not a connection, so its approval works.
          locked={!!lock && c.kind !== 'domain_jit'}
          onDecided={() => void mutate()}
        />
      ))}
      {closed.map((c) => (
        <ClosedChange key={c.id} change={c} />
      ))}
    </PageStack>
  )
}
