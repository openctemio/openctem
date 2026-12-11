'use client'

import { useEffect, useRef } from 'react'
import { Pin, PinOff } from 'lucide-react'
import { SidebarMenuAction } from '@/components/ui/sidebar'
import { cn } from '@/lib/utils'
import { useIsMobile } from '@/hooks/use-mobile'
import { useTranslation } from '@/context/i18n-provider'
import { useNavPins, type NavPin } from '../api/use-nav-pins'

/**
 * The pin button of a sidebar row: shown while the pointer is on that row
 * (or the button has keyboard focus), it pins the row to the top of the
 * sidebar or unpins it. Only the hovered row shows its pin: a menu item's
 * hover covers its quick-view sub-list, and a clicked link keeps focus in
 * it, so neither the item's group hover nor focus-within is used. The button
 * sits on the row's hover background so it covers the row's count. Not in the phone drawer: there is no
 * hover, so every row carried a pin glyph over its count; the drawer is for
 * going somewhere, and pins are managed from a wider screen.
 *
 * The button is out of the Tab order: with it, every sidebar row cost two
 * Tab presses and the sidebar alone took about 36 before the page. A keyboard
 * person pins the focused row with P.
 */
export function PinAction({
  pin,
  label,
  sub,
}: {
  pin: Pick<NavPin, 'kind' | 'ref'>
  label: string
  /** In a sub-list row (quick views): shown on that row's hover only. */
  sub?: boolean
}) {
  const { t } = useTranslation()
  const { isPinned, toggle } = useNavPins()
  const isMobile = useIsMobile()
  const ref = useRef<HTMLButtonElement>(null)
  const pinned = isPinned(pin)
  // `pin` is rebuilt on each render; its identity is kind and ref.
  const { kind: pinKind, ref: pinRef } = pin
  useEffect(() => {
    const row = ref.current?.parentElement
    if (!row) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'p' || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return
      // Only on the row's own link or button (not a quick-view sub-row).
      const target = e.target as HTMLElement | null
      if (!target || target === ref.current || target.closest('[data-slot="pin-action"]')) return
      if (target.closest('li') !== row) return
      e.preventDefault()
      void toggle({ kind: pinKind, ref: pinRef })
    }
    row.addEventListener('keydown', onKeyDown)
    return () => row.removeEventListener('keydown', onKeyDown)
  }, [toggle, pinKind, pinRef])
  if (isMobile) return null
  const name = pinned
    ? t('nav.pins.unpin', 'Unpin {name}', { name: label })
    : t('nav.pins.pin', 'Pin {name} to the top', { name: label })
  return (
    <SidebarMenuAction
      className={cn(
        'bg-sidebar-accent md:opacity-0 hover:opacity-100 focus-visible:opacity-100',
        sub
          ? 'top-1 -end-1 group-hover/menu-sub-item:opacity-100'
          : 'peer-hover/menu-button:opacity-100'
      )}
      ref={ref}
      tabIndex={-1}
      aria-label={name}
      title={`${name} (${t('nav.pins.key', 'press P on the item')})`}
      aria-pressed={pinned}
      data-slot="pin-action"
      onClick={(e) => {
        e.preventDefault()
        e.stopPropagation()
        void toggle({ kind: pinKind, ref: pinRef })
      }}
    >
      {pinned ? <PinOff aria-hidden /> : <Pin aria-hidden />}
    </SidebarMenuAction>
  )
}
