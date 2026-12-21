'use client'

import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { SheetDetailToolbar } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import type { WebEndpointResponse } from '@/lib/api/generated'
import { EndpointDetail } from './endpoint-detail'

export { RISK_LABEL, SOURCE_LABEL, useWebLabels } from './endpoint-detail'

export interface EndpointSheetProps {
  endpointId: string | null
  onClose: () => void
  /** Called after a state change, so the list can refresh. */
  onChanged?: (e: WebEndpointResponse) => void
  /** Starts a scan of the site (the caller's scan gate); no callback, no Rescan. */
  onRescan?: () => void
}

/**
 * One endpoint as an overlay: the Web surface page, and the Web tab of an
 * asset below 1024 px (wider, the tab shows the same body in its detail pane
 * instead, never both).
 */
export function EndpointSheet({ endpointId, onClose, onChanged, onRescan }: EndpointSheetProps) {
  const { t } = useTranslation()
  return (
    <Sheet open={endpointId !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" showCloseButton={false} className="w-full sm:max-w-xl">
        {/* The toolbar has the close button; title and description are for assistive tech. */}
        <SheetHeader className="block p-0 sm:p-0">
          <SheetTitle className="sr-only">
            {t('attackSurface.web.sheet.title', 'Web endpoint')}
          </SheetTitle>
          <SheetDescription className="sr-only">
            {t(
              'attackSurface.web.sheet.description',
              'The endpoint, how it was found and its parameter names.'
            )}
          </SheetDescription>
          <SheetDetailToolbar
            title={t('attackSurface.web.sheet.title', 'Web endpoint')}
            onClose={onClose}
          />
        </SheetHeader>
        <SheetBody className="p-0">
          {endpointId && (
            <EndpointDetail
              endpointId={endpointId}
              variant="sheet"
              onChanged={onChanged}
              onRescan={onRescan}
            />
          )}
        </SheetBody>
      </SheetContent>
    </Sheet>
  )
}
