'use client'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'
import { oidcTestFailureText, type SignInTestResult } from '@/features/sso/lib/test-failure-text'

import { PROVIDER_LABEL, type SSOProvider } from './types'

export function TestFailedDialog({
  provider,
  result,
  onLater,
  onEdit,
}: {
  provider: SSOProvider
  result: SignInTestResult
  onLater: () => void
  onEdit: () => void
}) {
  const { t } = useTranslation()
  return (
    <Dialog open onOpenChange={(open) => !open && onLater()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('settings.ssoSetup.failed.title', 'The test sign-in did not work')}
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {/* submit-error-ok: the result this dialog shows */}
          <Alert variant="destructive">
            <AlertDescription>
              {oidcTestFailureText(result, PROVIDER_LABEL[provider], t)}
            </AlertDescription>
          </Alert>
          <p className="text-muted-foreground text-sm">
            {t(
              'settings.ssoSetup.failed.saved',
              'Your entries are saved. Nobody can sign in this way until a test passes and an owner turns it on.'
            )}
          </p>
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onLater}>
            {t('settings.ssoSetup.failed.later', 'Later')}
          </Button>
          <Button type="button" onClick={onEdit}>
            {t('settings.ssoSetup.edit', 'Edit')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
