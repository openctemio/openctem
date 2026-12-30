'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { Check, CircleSlash, Clock, Copy } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { usePendingSSOChanges } from '@console/features/saml/api/use-saml-config'
import type { SSOChange } from '@/features/sso-approvals/api/use-sso-changes'
import { changeSummary } from '@/features/sso-approvals/lib/change-summary'
import { Button } from '@/components/ui/button'
import { copyToClipboard } from '@/lib/clipboard'
import { formatDate } from '@/lib/app-locale'
import { approvalUrl } from '@console/features/sso-setup/lib/sso-setup'

/**
 * Admin console: SSO changes submitted for this organization that wait for an
 * owner's approval, and the link to send to an owner; and those closed lately
 * with their connection. Nothing is shown without either.
 */
export function PendingSSOChangesNotice({
  tenantId,
  appUrl,
}: {
  tenantId: string
  /** The tenant app's public address; without it there is no link to copy. */
  appUrl?: string
}) {
  const { data } = usePendingSSOChanges(tenantId)
  const changes = data?.changes ?? []
  const closed = data?.closed ?? []
  return (
    <>
      {closed.length > 0 && <ClosedChanges changes={closed} />}
      {changes.length > 0 && <WaitingChanges changes={changes} appUrl={appUrl} />}
    </>
  )
}

/** Changes that nobody can approve any more because their connection is off or gone. */
function ClosedChanges({ changes }: { changes: SSOChange[] }) {
  const { t, locale } = useTranslation()
  return (
    <Alert data-testid="sso-changes-closed">
      <CircleSlash className="h-4 w-4" />
      <AlertTitle>
        {t('admin.pendingSsoChangesNotice.closed', 'No longer waiting for approval')}
      </AlertTitle>
      <AlertDescription>
        <ul className="list-disc space-y-1 pl-4">
          {changes.map((c) => (
            <li key={c.id} className="break-words">
              {changeSummary(t, locale, c)}.{' '}
              {c.closed_reason === 'connection_removed'
                ? t(
                    'admin.pendingSsoChangesNotice.closedRemoved',
                    'Closed because the connection was removed.'
                  )
                : t(
                    'admin.pendingSsoChangesNotice.closedTurnedOff',
                    'Closed because the connection was turned off. Propose it again if it is still needed.'
                  )}
            </li>
          ))}
        </ul>
      </AlertDescription>
    </Alert>
  )
}

function WaitingChanges({ changes, appUrl }: { changes: SSOChange[]; appUrl?: string }) {
  const { t, locale } = useTranslation()
  return (
    <Alert>
      <Clock className="h-4 w-4" />
      <AlertTitle>
        {t('admin.pendingSsoChangesNotice.waitingForAnOwnerS', "Waiting for an owner's approval")}
      </AlertTitle>
      <AlertDescription>
        <p>
          {t(
            'admin.pendingSsoChangesNotice.theseChangesDoNotTake',
            'These changes do not take effect until an owner of the organization approves them under Settings › Sign-in and security › Sign-in › Joining › SSO changes.'
          )}
        </p>
        <ul className="mt-2 list-disc space-y-1 pl-4">
          {changes.map((c) => (
            <li key={c.id} className="break-words">
              {changeSummary(t, locale, c)}{' '}
              {t('admin.pendingSsoChangesNotice.expires', '(expires {date})', {
                date: formatDate(new Date(c.expires_at)),
              })}
            </li>
          ))}
        </ul>
        <CopyApprovalLink url={approvalUrl(appUrl)} />
      </AlertDescription>
    </Alert>
  )
}

function CopyApprovalLink({ url }: { url: string | null }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  if (!url) return null
  const Icon = copied ? Check : Copy
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      className="mt-2"
      onClick={async () => {
        if (!(await copyToClipboard(url))) return
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
    >
      <Icon aria-hidden className="size-4" />
      {copied
        ? t('admin.pendingSsoChangesNotice.copied', 'Copied')
        : t('admin.pendingSsoChangesNotice.copyLink', 'Copy approval link')}
    </Button>
  )
}
