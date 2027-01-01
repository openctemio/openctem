'use client'

import { BellOff } from 'lucide-react'
import { usePathname } from 'next/navigation'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { HEADER_ICON_BUTTON } from '@/components/layout/header-controls'
import { useTranslation } from '@/context/i18n-provider'
import { useAlertDestinations } from '../api/use-platform-settings'

export const ALERTS_URL = '/system/alerts'

/**
 * No alert destination works: a small mark in the header of the pages that do
 * not say it themselves (Overview lists it under "Needs attention", the Alerts
 * page shows each destination's state), opening the Alerts page.
 */
export function AlertsUnreachedMark() {
  const { t } = useTranslation()
  const pathname = usePathname()
  const { data } = useAlertDestinations()
  if (!data || data.reached || pathname === '/' || pathname === ALERTS_URL) return null
  const label = t('admin.alerts.unreached.title', 'Alerts reach nobody')
  return (
    <Button asChild variant="ghost" size="icon" className={HEADER_ICON_BUTTON}>
      <Link href={ALERTS_URL} aria-label={label} title={label} data-testid="alerts-unreached-mark">
        <BellOff className="text-warning" aria-hidden />
      </Link>
    </Button>
  )
}
