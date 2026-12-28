'use client'

/**
 * "High-risk automations and AI knowledge need a second person": one switch
 * of the organization's security settings, shown on Settings > Approval rules
 * (research note 549 OD-7). Off by default: the person who publishes a
 * high-risk automation re-verifies and is audited, and an author may approve
 * their own AI knowledge. Only the owner changes it (the API decides again,
 * with a recent sign-in); turning it off tells the owners and administrators.
 */

import { toast } from 'sonner'

import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { SettingsSwitchRow } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions } from '@/lib/permissions'

import { useTenantSettings, useUpdateSecuritySettings } from '../api/use-tenant-settings'

export function SecondApproverRow() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id
  const { isOwner } = usePermissions()
  const { settings, mutate } = useTenantSettings(tenantId)
  const { updateSecuritySettings, isUpdating } = useUpdateSecuritySettings(tenantId)
  if (!settings) return null
  const on = !!settings.security?.high_risk_second_approver
  const owner = isOwner()

  const change = async (next: boolean) => {
    try {
      const result = await updateSecuritySettings({ high_risk_second_approver: next })
      if (result) await mutate(result, { revalidate: false })
      toast.success(t('settings.approvals.secondApproverSaved'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('settings.approvals.secondApproverFailed')))
    }
  }

  return (
    <SettingsSwitchRow
      id="high-risk-second-approver"
      label={t('settings.approvals.secondApprover')}
      hint={
        owner
          ? t('settings.approvals.secondApproverHint')
          : t('settings.approvals.secondApproverOwnerOnly')
      }
      checked={on}
      onCheckedChange={(v) => void change(v)}
      disabled={!owner || isUpdating}
    />
  )
}
