'use client'

import * as React from 'react'
import { ChevronDown } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { giveFocusBack } from '@/components/ui/focus-return'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { loadPart } from '@/lib/deployment-skew'
import { ViewPickerRows, type ViewPickerRowsProps } from './view-picker-rows'

const ViewPickerSheet = React.lazy(() => loadPart(() => import('./view-picker-sheet')))

/**
 * A list's title as the button that changes the view: the title names the view
 * the list shows, and the panel under it (a bottom sheet on a phone) lists every
 * view. It stays mounted while a view loads, so the focus comes back to it.
 */
export function ViewPicker({
  title,
  open,
  onOpenChange,
  onWanted,
  ...rows
}: Omit<ViewPickerRowsProps, 'touch' | 'onClose'> & {
  /** The view's name; empty while it loads. */
  title: string
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The picker is about to open: load what it lists. */
  onWanted: () => void
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const trigger = React.useRef<HTMLButtonElement>(null)
  const close = () => onOpenChange(false)

  const button = (
    <Button
      ref={trigger}
      variant="ghost"
      data-testid="view-picker"
      title={title || undefined}
      aria-description={rows.label}
      onPointerEnter={onWanted}
      onFocus={onWanted}
      // The words start on the page's edge and the count follows the chevron:
      // the button's own padding hangs outside both.
      className="-mx-2 min-w-0 shrink px-2 has-[>svg]:px-2"
      {...(phone && {
        'aria-haspopup': 'dialog' as const,
        'aria-expanded': open,
        onClick: () => onOpenChange(true),
      })}
    >
      {title ? (
        <span dir="auto" className="min-w-0 truncate [unicode-bidi:isolate]">
          {title}
        </span>
      ) : (
        <span className="text-muted-foreground">{t('common.loading', 'Loading…')}</span>
      )}
      <ChevronDown aria-hidden className="shrink-0 text-muted-foreground" />
    </Button>
  )

  if (phone)
    return (
      <>
        {button}
        {open && (
          <React.Suspense fallback={null}>
            <ViewPickerSheet
              {...rows}
              open={open}
              onOpenChange={onOpenChange}
              onClose={close}
              returnFocusTo={trigger}
            />
          </React.Suspense>
        )}
      </>
    )

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger asChild>{button}</PopoverTrigger>
      <PopoverContent
        align="start"
        aria-label={rows.label}
        className="w-90 p-1"
        onOpenAutoFocus={(e) => {
          const panel = e.currentTarget as HTMLElement | null
          const current = panel?.querySelector<HTMLElement>('[aria-current]')
          if (!current) return
          e.preventDefault()
          current.focus({ preventScroll: true })
        }}
        onCloseAutoFocus={(e) => giveFocusBack(e, trigger.current)}
      >
        <ViewPickerRows {...rows} onClose={close} />
      </PopoverContent>
    </Popover>
  )
}
