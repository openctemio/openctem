'use client'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'

/** Why the last connection stays while single sign-on is required. */
export function LastConnectionDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('orgSso.last.title', 'Turn off "Require single sign-on" first')}
          </DialogTitle>
          <DialogDescription className="sr-only">
            {t(
              'orgSso.last.body',
              'This is the last connection. Without it, members could not get in. Nothing changed.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <p className="text-sm text-muted-foreground" aria-hidden>
            {t(
              'orgSso.last.body',
              'This is the last connection. Without it, members could not get in. Nothing changed.'
            )}
          </p>
        </DialogBody>
        <DialogFooter>
          <Button type="button" onClick={onClose}>
            {t('orgSso.last.close', 'Close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
