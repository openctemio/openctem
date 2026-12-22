'use client'

/**
 * Personal e-mail (server/docs/specs/personal-email.md): whether the
 * organization e-mails people about their own work. An administrator turns it
 * on in Settings > Notifications; an organization from before the feature
 * starts off and its administrators see one notice.
 */

import { useState } from 'react'
import { Mail } from 'lucide-react'
import { toast } from 'sonner'
import useSWR from 'swr'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useBootstrapPending } from '@/context/bootstrap-provider'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { SettingsSection, SettingsSwitchRow } from '@/features/shared'
import { get, put } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission } from '@/lib/permissions/constants'
import { usePermissions } from '@/lib/permissions/hooks'
import { cn } from '@/lib/utils'

const URL = '/api/v1/organization/settings/work-email'

interface WorkEmailSettings {
  enabled: boolean
  /** Only what happens after this is e-mailed. */
  since?: string
  /** From before the feature, and nobody has decided yet. */
  notice: boolean
}

/** The setting, and how to change it; nothing is read for people who may not. */
function useWorkEmail() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const { can, isAtLeast } = usePermissions()
  const pending = useBootstrapPending()
  const allowed = isAtLeast('admin') && can(Permission.SettingsWrite)
  const { data, mutate } = useSWR<WorkEmailSettings>(
    !pending && allowed && currentTenant ? [URL, currentTenant.id] : null,
    () => get<WorkEmailSettings>(URL),
    { revalidateOnFocus: false, revalidateOnReconnect: false, shouldRetryOnError: false }
  )
  const [saving, setSaving] = useState(false)
  const save = async (body: { enabled: boolean } | { dismiss_notice: true }) => {
    setSaving(true)
    try {
      await mutate(await put<WorkEmailSettings>(URL, body), { revalidate: false })
      if ('enabled' in body) {
        toast.success(t(body.enabled ? 'workEmail.turnedOn' : 'workEmail.turnedOff'))
      }
    } catch (e) {
      toast.error(getErrorMessage(e, t('workEmail.saveFailed')))
    } finally {
      setSaving(false)
    }
  }
  return { data, saving, save }
}

/** One notice for administrators after the upgrade, until one of them decides. */
export function WorkEmailBanner({ className }: { className?: string }) {
  const { t } = useTranslation()
  const { data, saving, save } = useWorkEmail()
  if (!data?.notice) return null
  return (
    <Alert
      data-testid="work-email-banner"
      className={cn('sm:items-center sm:[&>svg]:translate-y-0', className)}
    >
      <Mail aria-hidden="true" />
      <AlertDescription className="flex max-w-none flex-col gap-2 space-y-0 sm:flex-row sm:items-center">
        <span className="min-w-0 flex-1 break-words">{t('workEmail.notice')}</span>
        <span className="flex shrink-0 gap-2">
          <Button size="sm" disabled={saving} onClick={() => void save({ enabled: true })}>
            {t('workEmail.turnOn')}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={saving}
            onClick={() => void save({ dismiss_notice: true })}
          >
            {t('workEmail.notNow')}
          </Button>
        </span>
      </AlertDescription>
    </Alert>
  )
}

/** The organization's switch, saved at once. */
export function WorkEmailSection() {
  const { t } = useTranslation()
  const { data, saving, save } = useWorkEmail()
  if (!data) return null
  return (
    <SettingsSection framed id="work-email" title={t('workEmail.section')}>
      <SettingsSwitchRow
        id="work-email-enabled"
        label={t('workEmail.title')}
        hint={t('workEmail.hint')}
        checked={data.enabled}
        disabled={saving}
        onCheckedChange={(enabled) => void save({ enabled })}
      />
    </SettingsSection>
  )
}
