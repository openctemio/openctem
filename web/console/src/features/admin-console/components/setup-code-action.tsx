'use client'

import { useState } from 'react'
import { KeyRound, Loader2 } from 'lucide-react'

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
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { CopyableValue } from '@/components/copyable-value'
import { useOneTimeSecretGuard } from '@/features/shared/components/one-time-secret-guard'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDateTime } from '@/lib/app-locale'

import { issuePlatformUserSetupCode } from '../api/use-platform-users'
import type { PlatformUserDetail } from '../types'

type Organizations = PlatformUserDetail['membership_list']

/** The organizations a setup code can be given for: the ones the person owns. */
export const ownedOrganizations = (user: PlatformUserDetail): Organizations =>
  user.membership_list.filter((m) => m.role === 'owner' && m.status === 'active')

/**
 * The code an owner who cannot get an emailed one types to set up an
 * authenticator. It is shown once and kept nowhere.
 */
export function SetupCodeAction({ user }: { user: PlatformUserDetail }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const label = t('admin.users.setupCode.give', 'Give a setup code')
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <KeyRound className="me-2 size-4" aria-hidden />
        {label}
      </Button>
      {open && <SetupCodeDialog user={user} onClose={() => setOpen(false)} />}
    </>
  )
}

function SetupCodeDialog({ user, onClose }: { user: PlatformUserDetail; onClose: () => void }) {
  const { t } = useTranslation()
  const organizations = ownedOrganizations(user)
  const [tenantId, setTenantId] = useState(organizations[0]?.tenant_id ?? '')
  const [code, setCode] = useState<{ code: string; expires_at: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const guard = useOneTimeSecretGuard(!!code, onClose, 'code')
  const title = t('admin.users.setupCode.title', 'Setup code')

  const give = async () => {
    setBusy(true)
    setError(null)
    try {
      setCode(await issuePlatformUserSetupCode(user.id, tenantId))
    } catch (e) {
      setError(getErrorMessage(e, t('admin.users.setupCode.failed', 'No code was made.')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Dialog open onOpenChange={(next) => !next && guard.requestClose()}>
        <DialogContent size="sm" {...guard.contentProps}>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>
              {t(
                'admin.users.setupCode.what',
                'Make sure you are talking to the right person. It works once, for 1 hour.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="space-y-3">
            {code ? (
              <>
                <CopyableValue label={title} value={code.code} />
                <p className="text-muted-foreground text-body">
                  {t('admin.users.setupCode.until', 'Shown once. Works until {when}.', {
                    when: formatDateTime(new Date(code.expires_at)),
                  })}
                </p>
              </>
            ) : (
              <div className="space-y-1">
                <Label htmlFor="setup-code-organization">
                  {t('admin.users.setupCode.organization', 'Organization')}
                </Label>
                <Select value={tenantId} onValueChange={setTenantId}>
                  <SelectTrigger id="setup-code-organization" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {organizations.map((o) => (
                      <SelectItem key={o.tenant_id} value={o.tenant_id}>
                        {o.tenant_name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
          </DialogBody>
          <DialogSubmitError message={error} />
          <DialogFooter>
            {code ? (
              <Button onClick={guard.requestClose}>
                {t('admin.users.setupCode.done', 'Done')}
              </Button>
            ) : (
              <>
                <Button type="button" variant="outline" onClick={onClose}>
                  {t('confirm.cancel', 'Cancel')}
                </Button>
                <Button onClick={() => void give()} disabled={busy || !tenantId}>
                  {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
                  {t('admin.users.setupCode.give', 'Give a setup code')}
                </Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {guard.confirm}
    </>
  )
}
