'use client'

import { BellOff } from 'lucide-react'
import { usePathname } from 'next/navigation'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { HEADER_ICON_BUTTON } from '@/components/layout/header-controls'
import { ShellNoticeFrame } from '@/components/layout/main'
import { useTranslation } from '@/context/i18n-provider'
import { useAlertDestinations } from '../api/use-platform-settings'

export const ALERTS_URL = '/system/alerts'

/**
 * One line on the Alerts page while no alert destination works, not
 * dismissible. It opens to the explanation. Overview says it in "Needs
 * attention" and every other page with a mark in the header
 * (AlertsUnreachedMark).
 */
export function AlertsUnreachedBanner() {
  const { t } = useTranslation()
  const pathname = usePathname()
  const { data } = useAlertDestinations()
  if (!data || data.reached || pathname !== ALERTS_URL) return null
  return (
    <ShellNoticeFrame className="pt-2">
      <details
        className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-body"
        data-testid="alerts-unreached-banner"
      >
        <summary className="cursor-pointer font-medium">
          <BellOff className="me-2 inline size-4 text-warning" aria-hidden="true" />
          {t('admin.alerts.unreached.title', 'Alerts reach nobody')}
        </summary>
        <p className="ps-6 pt-2">
          {t(
            'admin.alerts.unreached.body',
            'Every alert destination is off or not working. Problems are only shown in this console.'
          )}
        </p>
      </details>
    </ShellNoticeFrame>
  )
}

/**
 * The same state in the header of the pages that do not say it themselves: a
 * small mark that opens the Alerts page.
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
