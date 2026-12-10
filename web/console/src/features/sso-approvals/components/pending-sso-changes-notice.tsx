'use client'

import { useTranslation } from '@/context/i18n-provider'
import { Clock } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { usePendingSSOChanges } from '@console/features/saml/api/use-saml-config'
import { formatDate } from '@/lib/app-locale'

/**
 * Admin console: SSO changes submitted for this organization that wait for an
 * owner's approval (RFC-022). Nothing is shown when none is pending.
 */
export function PendingSSOChangesNotice({ tenantId }: { tenantId: string }) {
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
            'These changes do not take effect until an owner of the organization approves them under Settings › Sign-in and oversight › Sign-in › Joining › SSO changes.'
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
      </AlertDescription>
    </Alert>
  )
}
