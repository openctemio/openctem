'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useEmailSettings } from '../api/use-email-settings'

/**
 * A text that says someone is emailed, or its `NoEmail` form while this
 * platform is known not to send email. While that is not known, the usual text
 * stands.
 */
export function MailText({ k, vars }: { k: string; vars?: Record<string, string | number> }) {
  const { t } = useTranslation()
  const { data } = useEmailSettings()
  return <>{t(data?.enabled === false ? `${k}NoEmail` : k, undefined, vars)}</>
}
