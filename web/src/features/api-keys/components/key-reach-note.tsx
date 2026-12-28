'use client'

import useSWR from 'swr'
import { AlertTriangle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { get } from '@/lib/api/client'

/**
 * How many assets a new key will see: the signed-in person's own, or with
 * `accountId` a service account's. A key sees the assets of its owner's teams,
 * never an administrator's full view, so an administrator without a team gets a
 * key that returns nothing: say it before the key is made. Says nothing while
 * the number is not known.
 */
export function KeyReachNote({ accountId }: { accountId?: string }) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const url = accountId
    ? `/api/v1/service-accounts/${encodeURIComponent(accountId)}/api-keys/reach`
    : '/api/v1/api-keys/reach'
  const { data } = useSWR<{ visible_assets?: number }>(currentTenant ? url : null, (u: string) =>
    get<{ visible_assets?: number }>(u)
  )
  const count = data?.visible_assets
  if (count === undefined) return null
  if (count > 0) {
    return (
      <p className="text-xs text-muted-foreground" data-testid="key-reach">
        {accountId
          ? t(
              'settings.apiKeys.reach.accountSome',
              "This key will see {count, plural, one {# asset} other {# assets}}: those of the service account's teams and those it owns.",
              { count }
            )
          : t(
              'settings.apiKeys.reach.some',
              'This key will see {count, plural, one {# asset} other {# assets}}: those of your teams and those you own.',
              { count }
            )}
      </p>
    )
  }
  return (
    <p
      role="note"
      className="flex items-start gap-2 rounded-md border p-3 text-sm"
      data-testid="key-reach"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
      {accountId
        ? t(
            'settings.apiKeys.reach.accountNone',
            "This key will see 0 assets. A key sees only the assets of the service account's teams and those it owns. Add the account to a team that has assets first."
          )
        : t(
            'settings.apiKeys.reach.none',
            'This key will see 0 assets. A key sees only the assets of your teams and those you own, even if you are an administrator. Join a team that has assets first.'
          )}
    </p>
  )
}
