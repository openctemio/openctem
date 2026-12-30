'use client'

import type { RefObject } from 'react'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Drawer,
  DrawerClose,
  DrawerContent,
  DrawerDescription,
  DrawerHandle,
  DrawerTitle,
} from '@/components/ui/drawer'
import { giveFocusBack } from '@/components/ui/focus-return'
import { useTranslation } from '@/context/i18n-provider'
import { ViewPickerRows, type ViewPickerRowsProps } from './view-picker-rows'

/** The view picker on a phone: a bottom sheet. Loaded when a phone opens it. */
export default function ViewPickerSheet({
  open,
  onOpenChange,
  returnFocusTo,
  ...rows
}: ViewPickerRowsProps & {
  open: boolean
  onOpenChange: (open: boolean) => void
  returnFocusTo: RefObject<HTMLElement | null>
}) {
  const { t } = useTranslation()
  return (
    <Drawer open={open} onOpenChange={onOpenChange}>
      <DrawerContent
        className="max-h-[85dvh] bg-popover pb-[max(1rem,env(safe-area-inset-bottom))] outline-none"
        onCloseAutoFocus={(e) => giveFocusBack(e, returnFocusTo.current)}
      >
        <DrawerHandle />
        <div className="flex h-12 shrink-0 items-center gap-2 ps-4 pe-2">
          <DrawerTitle className="min-w-0 flex-1 truncate text-body font-medium text-muted-foreground">
            {rows.label}
          </DrawerTitle>
          <DrawerClose asChild>
            <Button variant="ghost" size="icon" aria-label={t('common.actionMenu.close', 'Close')}>
              <X aria-hidden />
            </Button>
          </DrawerClose>
        </div>
        <DrawerDescription className="sr-only">{rows.label}</DrawerDescription>
        <div className="scroll-cue min-h-0 flex-1 overflow-y-auto overscroll-contain">
          <ViewPickerRows {...rows} touch />
        </div>
      </DrawerContent>
    </Drawer>
  )
}
