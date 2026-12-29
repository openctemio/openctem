'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { Check, Clock, Copy } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { usePendingSSOChanges } from '@console/features/saml/api/use-saml-config'
import { Button } from '@/components/ui/button'
import { copyToClipboard } from '@/lib/clipboard'
import { formatDate } from '@/lib/app-locale'
import { approvalUrl } from '@console/features/sso-setup/lib/sso-setup'

/**
 * Admin console: SSO changes submitted for this organization that wait for an
 * owner's approval, and the link to send to an owner. Nothing is shown when
 * none is pending.
 */
export function PendingSSOChangesNotice({
  tenantId,
  appUrl,
}: {
  tenantId: string
  /** The tenant app's public address; without it there is no link to copy. */
  appUrl?: string
}) {
  const { t } = useTranslation()

  const { data } = usePendingSSOChanges(tenantId)
  const changes = data?.changes ?? []
  if (changes.length === 0) return null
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
            <li key={c.id}>
              {c.summary}{' '}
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
