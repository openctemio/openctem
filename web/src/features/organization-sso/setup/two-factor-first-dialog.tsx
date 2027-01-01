'use client'

/** Turning on needs a code: an account without one sets it up first and comes back. */

import Link from '@/components/link'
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

import { turnOnReturnUrl } from './use-own-code'

export function TwoFactorFirstDialog({
  draftId,
  onCancel,
}: {
  /** The setup to come back to. */
  draftId: string
  onCancel: () => void
}) {
  const { t } = useTranslation()
  const next = turnOnReturnUrl(draftId)
  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('settings.ssoSetup.twoFactor.title', 'Set up two-factor authentication first')}
          </DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            {t(
              'settings.ssoSetup.twoFactor.text',
              'Changing how people sign in needs a code from your authenticator app. Then you come back here.'
            )}
          </DialogDescription>
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('settings.ssoSetup.cancel', 'Cancel')}
          </Button>
          <Button asChild>
            <Link href={`/two-factor-setup?next=${encodeURIComponent(next)}`}>
              {t('settings.ssoSetup.setUp', 'Set up')}
            </Link>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
