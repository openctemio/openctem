'use client'

import type * as React from 'react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'

/** What is on screen: the question and its fix are worded for it. */
export type OneTimeSecretKind = 'key' | 'token' | 'link' | 'code'

/**
 * Keeps a dialog that shows a one-time secret (API key, token, invitation or
 * setup link) from being dismissed by accident. While `active` (the secret
 * is on screen and not yet copied) an outside click does nothing, and Esc or
 * the close button ask "Close without copying?" first. Spread `contentProps`
 * on the DialogContent, pass `requestClose` as the dialog's onOpenChange
 * handler and render `confirm` next to the dialog.
 *
 * Every dialog that shows a secret once uses this one hook, so they all
 * behave the same way.
 */
export function useOneTimeSecretGuard(
  active: boolean,
  onClose: () => void,
  kind: OneTimeSecretKind = 'key'
) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)

  const requestClose = () => {
    if (active) setAsking(true)
    else onClose()
  }

  const contentProps = active
    ? {
        onPointerDownOutside: (e: Event) => e.preventDefault(),
        onInteractOutside: (e: Event) => e.preventDefault(),
        onEscapeKeyDown: (e: KeyboardEvent) => {
          e.preventDefault()
          setAsking(true)
        },
      }
    : {}

  const confirm: React.ReactNode = (
    <ConfirmDialog
      open={asking}
      onOpenChange={setAsking}
      title={t(`common.oneTimeGuard.${kind}.title`)}
      desc={t(`common.oneTimeGuard.${kind}.desc`)}
      confirmText={t('common.oneTimeGuard.confirm')}
      cancelBtnText={t('common.oneTimeGuard.cancel')}
      destructive
      handleConfirm={() => {
        setAsking(false)
        onClose()
      }}
    />
  )

  return { requestClose, contentProps, confirm }
}
