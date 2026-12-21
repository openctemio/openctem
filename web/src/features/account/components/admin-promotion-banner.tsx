'use client'

import { usePathname } from 'next/navigation'
import { ShieldCheck } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { Alert, AlertDescription } from '@/components/ui/alert'

import { useProfile } from '../api/use-profile'
import { ADMIN_PROMOTION_PAGE } from '../lib/admin-promotion-token'

/**
 * Tells a signed-in account that it was asked to become a platform
 * administrator (server/docs/architecture/admin-promotion.md). The answer
 * needs the e-mailed link (its token), so the notice points there; the page
 * also works from the link kept in this tab after signing in. Hidden on the
 * page itself and when nothing is waiting.
 */
export function AdminPromotionBanner({
  className,
  enabled = true,
}: {
  className?: string
  /** False while the browser has no session that can read it yet. */
  enabled?: boolean
}) {
  const { t } = useTranslation()
  const pathname = usePathname()
  // The profile says so (the session bootstrap in the app shell, GET /users/me
  // in the account area), so the notice costs no request of its own.
  const { profile } = useProfile(enabled)
  if (!profile?.admin_promotion_expires_at || pathname === ADMIN_PROMOTION_PAGE) return null

  return (
    <Alert data-testid="admin-promotion-banner" className={className}>
      <ShieldCheck aria-hidden="true" />
      <AlertDescription className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <span className="min-w-0 flex-1 break-words">
          {t(
            'account.adminPromotion.banner',
            'You were asked to become a platform administrator. Open the link in the email we sent you to answer.'
          )}
        </span>
        <Button asChild size="sm" variant="outline">
          <Link href="/admin-promotion">{t('account.adminPromotion.bannerOpen', 'Open')}</Link>
        </Button>
      </AlertDescription>
    </Alert>
  )
}
