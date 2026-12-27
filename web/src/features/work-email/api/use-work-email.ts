'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import useSWR, { useSWRConfig } from 'swr'

import { useBootstrapPending } from '@/context/bootstrap-provider'
import { WORK_EMAIL_NOTICE_KEY } from '@/context/bootstrap-session'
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

/** Changes the setting; the notice and the switch both follow the answer. */
function useSaveWorkEmail() {
  const { t } = useTranslation()
  const { mutate } = useSWRConfig()
  const [saving, setSaving] = useState(false)
  const save = async (body: { enabled: boolean } | { dismiss_notice: true }) => {
    setSaving(true)
    try {
      const saved = await put<WorkEmailSettings>(URL, body)
      await Promise.all([
        mutate(URL, saved, { revalidate: false }),
        mutate(WORK_EMAIL_NOTICE_KEY, saved.notice, { revalidate: false }),
      ])
      if ('enabled' in body) {
        toast.success(t(body.enabled ? 'workEmail.turnedOn' : 'workEmail.turnedOff'))
      }
    } catch (e) {
      toast.error(getErrorMessage(e, t('workEmail.saveFailed')))
    } finally {
      setSaving(false)
    }
  }
  return { saving, save }
}

/**
 * Whether this person still has to decide. Cache only: the session bootstrap
 * says so to those who may decide, and no page sends a request for it.
 */
export function useWorkEmailNotice() {
  const { data: due = false } = useSWR<boolean>(WORK_EMAIL_NOTICE_KEY, null, {
    revalidateOnFocus: false,
    revalidateIfStale: false,
  })
  return { due, ...useSaveWorkEmail() }
}

/** The setting, for its own page; nothing is read for people who may not change it. */
export function useWorkEmail() {
  const { can, isAtLeast } = usePermissions()
  const pending = useBootstrapPending()
  const allowed = isAtLeast('admin') && can(Permission.SettingsWrite)
  const { data } = useSWR<WorkEmailSettings>(
    !pending && allowed ? URL : null,
    () => get<WorkEmailSettings>(URL),
    { revalidateOnFocus: false, revalidateOnReconnect: false, shouldRetryOnError: false }
  )
  return { data, ...useSaveWorkEmail() }
}
