'use client'

import Link from '@/components/link'
import { TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { ShellNoticeFrame } from '@/components/layout/main'
import { useTranslation } from '@/context/i18n-provider'
import { useAlertDestinations } from '../api/use-platform-settings'

/** Console-wide, not dismissible, while no alert destination works. */
export function AlertsUnreachedBanner() {
  const { t } = useTranslation()
  const { data } = useAlertDestinations()
  if (!data || data.reached) return null
  return (
    <ShellNoticeFrame className="pt-2">
      <Alert variant="destructive" data-testid="alerts-unreached-banner">
        <TriangleAlert />
        <AlertTitle>{t('admin.alerts.unreached.title', 'Alerts reach nobody')}</AlertTitle>
        <AlertDescription>
          <p>
            {t(
              'admin.alerts.unreached.body',
              'Every alert destination is off or not working. Problems are only shown in this console.'
            )}
          </p>
          <Link href="/system/alerts" className="font-medium underline underline-offset-4">
            {t('admin.alerts.unreached.open', 'Open alert destinations')}
          </Link>
        </AlertDescription>
      </Alert>
    </ShellNoticeFrame>
  )
}
