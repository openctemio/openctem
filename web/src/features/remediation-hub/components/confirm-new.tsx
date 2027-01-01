'use client'

/**
 * "Confirm them too, so work can start": whoever gives work and may confirm
 * findings can also confirm the New ones in it, in their own name. Without the
 * right nothing is drawn; the server refuses the field from anyone else. It is
 * never ticked in advance.
 */

import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import type { RemediationConfirmResult } from '../api/types'

export function ConfirmNewOption({
  id,
  checked,
  onCheckedChange,
  t,
}: {
  id: string
  checked: boolean
  onCheckedChange: (v: boolean) => void
  t: Translate
}) {
  const { hasPermission } = usePermissions()
  if (!hasPermission(Permission.FindingsStatus)) return null
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id={id}
        checked={checked}
        onCheckedChange={(v) => onCheckedChange(v === true)}
        aria-describedby={`${id}-hint`}
      />
      <div>
        <Label htmlFor={id}>{t('remediationHub.confirmNew.label')}</Label>
        <p id={`${id}-hint`} className="text-muted-foreground text-xs">
          {t('remediationHub.confirmNew.hint')}
        </p>
      </div>
    </div>
  )
}

type Translate = (
  key: string,
  fallback?: string,
  params?: Record<string, string | number>
) => string

/** What the toast adds: how many were confirmed, and how many stayed New. */
export function confirmNewText(results: (RemediationConfirmResult | undefined)[], t: Translate) {
  let confirmed = 0
  let left = 0
  for (const r of results) {
    confirmed += r?.confirmed ?? 0
    for (const n of r?.not_confirmed ?? []) left += n.count
  }
  return [
    confirmed ? t('remediationHub.confirmNew.done', undefined, { n: confirmed }) : '',
    left ? t('remediationHub.confirmNew.left', undefined, { n: left }) : '',
  ]
    .filter(Boolean)
    .join(' ')
}
