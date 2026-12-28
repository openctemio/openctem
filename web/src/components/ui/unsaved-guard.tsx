'use client'

/**
 * A dialog or a sheet closed by accident never drops typed text.
 *
 * Every DialogContent and SheetContent has this behind Escape, a click outside
 * and the close button (X): when a field inside holds text that differs from
 * what was there before the person touched it (`lib/unsaved-input`), closing
 * asks "Discard your changes?" first. A Cancel button is a decision and closes
 * at once.
 *
 * It sees the fields that are on screen, nothing else. A form that knows more
 * (chips, a step that is no longer shown, a draft) asks by itself with
 * `useDiscardPrompt` and sets `guardUnsaved={false}`, so nobody is asked twice.
 */

import {
  createContext,
  useCallback,
  useContext,
  useRef,
  useState,
  type MouseEvent,
  type ReactNode,
  type RefObject,
} from 'react'
import * as DialogPrimitive from '@radix-ui/react-dialog'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { hasUnsavedInputIn } from '@/lib/unsaved-input'

/** Holds an event that would close the modal; true when it now asks instead. */
type Hold = (e: { defaultPrevented: boolean; preventDefault: () => void }) => boolean

const HoldContext = createContext<Hold>(() => false)

export function useModalUnsavedGuard(
  content: RefObject<HTMLElement | null>,
  enabled: boolean
): { hold: Hold; wrap: (children: ReactNode) => ReactNode } {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)
  const closer = useRef<HTMLButtonElement | null>(null)
  const hold = useCallback<Hold>(
    (e) => {
      if (!enabled || e.defaultPrevented || !hasUnsavedInputIn(content.current)) return false
      e.preventDefault()
      setAsking(true)
      return true
    },
    [content, enabled]
  )
  const wrap = (children: ReactNode) => (
    <HoldContext.Provider value={hold}>
      {children}
      {asking && (
        <>
          <DialogPrimitive.Close ref={closer} hidden tabIndex={-1} />
          <ConfirmDialog
            open
            onOpenChange={setAsking}
            title={t('confirm.discardTitle', 'Discard your changes?')}
            desc={t('confirm.discardCloseDesc')}
            cancelBtnText={t('confirm.keepEditing', 'Keep editing')}
            confirmText={t('confirm.discard', 'Discard')}
            destructive
            handleConfirm={() => {
              closer.current?.click()
              setAsking(false)
            }}
          />
        </>
      )}
    </HoldContext.Provider>
  )
  return { hold, wrap }
}

/** The onClick of the close button (X). */
export function useHeldClose(): (e: MouseEvent<HTMLButtonElement>) => void {
  return useContext(HoldContext)
}
