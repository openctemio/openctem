'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import useSWR from 'swr'

import { useBootstrapPending } from '@/context/bootstrap-provider'
import { useTranslation } from '@/context/i18n-provider'
import { get, put } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission } from '@/lib/permissions/constants'
import { usePermissions } from '@/lib/permissions/hooks'

const URL = '/api/v1/organization/settings/work-email'

interface WorkEmailSettings {
  enabled: boolean
  /** Only what happens after this is e-mailed. */
  since?: string
  /** From before the feature, and nobody has decided yet. */
  notice: boolean
}

/** The setting, and how to change it; nothing is read for people who may not. */
export function useWorkEmail() {
  const { t } = useTranslation()
  const { can, isAtLeast } = usePermissions()
  const pending = useBootstrapPending()
  const allowed = isAtLeast('admin') && can(Permission.SettingsWrite)
  const { data, mutate } = useSWR<WorkEmailSettings>(
    !pending && allowed ? URL : null,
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
