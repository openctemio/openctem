'use client'

import useSWR from 'swr'
import { AlertTriangle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { get } from '@/lib/api/client'

/**
 * How many assets a new key of the signed-in person will see. A key sees the
 * assets of its owner's teams, never an administrator's full view, so an
 * administrator without a team gets a key that returns nothing: say it before
 * the key is made. Says nothing while the number is not known.
 */
export function KeyReachNote() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const { data } = useSWR<{ visible_assets?: number }>(
    currentTenant ? '/api/v1/api-keys/reach' : null,
    (url: string) => get<{ visible_assets?: number }>(url)
  )
  const count = data?.visible_assets
  if (count === undefined) return null
  if (count > 0) {
    return (
      <p className="text-xs text-muted-foreground" data-testid="key-reach">
        {t(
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
      {t(
        'settings.apiKeys.reach.none',
        'This key will see 0 assets. A key sees only the assets of your teams and those you own, even if you are an administrator. Join a team that has assets first.'
      )}
    </p>
  )
}
