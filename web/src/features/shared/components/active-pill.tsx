'use client'

import type * as React from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { TonePill } from '@/features/shared/components/tone-pill'

export interface ActivePillProps {
  /** Whether the thing (a rule, a workflow, a mapping, a trust) is switched on. */
  active: boolean
  /** The word for on; defaults to "Active". */
  activeLabel?: React.ReactNode
  /** The word for off; defaults to "Inactive". */
  inactiveLabel?: React.ReactNode
  /** Tooltip: what the state means. */
  title?: string
  className?: string
}

/**
 * The one on/off state of a configured thing: the shared state pill (icon and
 * plain text), success when on and muted when off. Pages never style an
 * "Active" badge of their own, so the word reads the same on every list.
 */
export function ActivePill({
  active,
  activeLabel,
  inactiveLabel,
  title,
  className,
}: ActivePillProps) {
  const { t } = useTranslation()
  return (
    <TonePill
      tone={active ? 'success' : 'muted'}
      state={active ? 'active' : 'inactive'}
      label={
        active
          ? (activeLabel ?? t('labels.status.active', 'Active'))
          : (inactiveLabel ?? t('labels.status.inactive', 'Inactive'))
      }
      title={title}
      className={className}
    />
  )
}
