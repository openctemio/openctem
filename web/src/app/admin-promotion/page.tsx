import type { Metadata } from 'next'
import { cookies } from 'next/headers'

import { EntryFrame } from '@/components/entry'
import { EntryScope } from '@/components/ui/density'
import { env } from '@/lib/env'
import { legalConfig } from '@/lib/legal'
import { legalSettings } from '@/lib/legal-settings'

import { AdminPromotionView } from './admin-promotion-view'

export const metadata: Metadata = {
  robots: { index: false, follow: false },
}

/**
 * /admin-promotion#token=...: the page the promotion e-mail links to. It
 * opens without a session so it can keep the token (from the fragment, on the
 * client) across the trip to sign in; the answer needs the signed-in account
 * the request names and a fresh code from its authenticator app
 * (server/docs/architecture/admin-promotion.md).
 */
export default async function AdminPromotionPage() {
  const cookieStore = await cookies()
  const hasSession = Boolean(
    cookieStore.get(env.auth.cookieName)?.value ||
    cookieStore.get(env.auth.refreshCookieName)?.value
  )
  const legal = legalConfig(await legalSettings())
  return (
    <EntryScope>
      <EntryFrame termsUrl={legal.termsUrl} privacyUrl={legal.privacyUrl}>
        <AdminPromotionView hasSession={hasSession} />
      </EntryFrame>
    </EntryScope>
  )
}
