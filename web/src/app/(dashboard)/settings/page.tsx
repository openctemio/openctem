'use client'

import { useEffect } from 'react'
import { useRouter } from 'next/navigation'
import { useTranslation } from '@/context/i18n-provider'
import { useSettingsHome } from '@/hooks/use-settings-nav'

/**
 * /settings opens the first settings page of this person: General, or for a
 * person who may not open it the first page of the menu they may
 * (settingsHome). The server does not know the permissions (the session cookie
 * carries none), so the choice waits for them here. `replace`, so Back returns
 * to the page before the settings; the query and hash go along.
 */
export default function SettingsHomePage() {
  const router = useRouter()
  const home = useSettingsHome()
  const { t } = useTranslation()

  useEffect(() => {
    if (home) router.replace(home + window.location.search + window.location.hash)
  }, [home, router])

  return (
    <p role="status" className="sr-only">
      {t('settings.opening', 'Opening settings')}
    </p>
  )
}
