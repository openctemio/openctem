'use client'

import { useId, useState } from 'react'
import { Ban } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { HintText } from '@/components/ui/hint-text'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { AdminConfirmDialog } from '@console/features/admin-console/components/admin-confirm-dialog'
import { turnOffConnection, useSignInLock, useTurnOffPreview } from '../api/use-sign-in-lock'

interface TurnOffConnectionProps {
  tenantId: string
  /** The organization's name. */
  organization: string
  connectionId: string
  /** The provider as people know it, e.g. Microsoft Entra ID. */
  label: string
  onDone: () => void
}

/**
 * "Turn off now" on a sign-in connection that is on: for a directory that may be
 * taken over. It says what happens to people first, and needs no owner.
 */
export function TurnOffConnectionAction(props: TurnOffConnectionProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button
        type="button"
        size="sm"
        variant="destructive-outline"
        onClick={() => setOpen(true)}
        data-testid="sso-turn-off-now"
      >
        <Ban className="size-4" />
        {t('admin.ssoLock.turnOffNow', 'Turn off now')}
      </Button>
      {open && <TurnOffDialog {...props} onOpenChange={setOpen} />}
    </>
  )
}

function TurnOffDialog({
  tenantId,
  organization,
  connectionId,
  label,
  onDone,
  onOpenChange,
}: TurnOffConnectionProps & { onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const [locked, setLocked] = useState(true)
  const [stopRequiring, setStopRequiring] = useState(false)
  const { data, error } = useTurnOffPreview(tenantId, connectionId, {
    stopRequiring,
    locked,
  })
  const { mutate: refreshLock } = useSignInLock(tenantId)
  const numbers = data?.numbers
  const names = { provider: label, name: organization }
  const whenToLock = t(
    'admin.ssoLock.whenToLockHint',
    'Keep it locked if the directory or an owner may be taken over.'
  )

  return (
    <AdminConfirmDialog
      open
      onOpenChange={onOpenChange}
      title={t('admin.ssoLock.title', 'Turn off {provider} for {name} now?', names)}
      destructive
      requireCode
      confirmLabel={t('admin.ssoLock.turnOffNow', 'Turn off now')}
      reasonPlaceholder={t('admin.ssoLock.reasonExample', 'Directory taken over, ticket 2231')}
      description={
        <p>
          {t(
            'admin.ssoLock.what',
            'Sessions started with this connection, or with none recorded, end now. With the lock, sessions of connections that are off end too. Other sessions, API keys and AI connections keep working. Owners are told and see the reason.'
          )}
        </p>
      }
      onConfirm={async ({ reason, totp_code }) => {
        const done = await turnOffConnection(tenantId, connectionId, {
          reason,
          locked,
          stopRequiring,
          totpCode: totp_code,
        })
        if (done.stop_requiring_failed) {
          toast.warning(
            t(
              'admin.ssoLock.stillRequired',
              '{provider} is off, but single sign-on is still required. Turn the requirement off below.',
              names
            ),
            { duration: 15000 }
          )
        } else {
          toast.success(t('admin.ssoLock.done', '{provider} is off.', names))
        }
        void refreshLock()
        onDone()
      }}
    >
      {numbers ? (
        <dl className="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">
            {t('admin.ssoLock.signedOut', 'Signed out now')}
          </dt>
          <dd className="text-end tabular-nums">{formatNumber(numbers.signed_out)}</dd>
          <dt className="text-muted-foreground">
            {t('admin.ssoLock.mayLose', 'May be left without a way in')}
          </dt>
          <dd className="text-end tabular-nums">{formatNumber(numbers.may_lose_access)}</dd>
          <dt className="text-muted-foreground">
            {t('admin.ssoLock.ownersIn', 'Owners who can get in')}
          </dt>
          <dd className="text-end tabular-nums">
            {t('admin.ssoLock.ofOwners', '{in} of {all}', {
              in: formatNumber(numbers.owners_still_in),
              all: formatNumber(numbers.owners),
            })}
          </dd>
        </dl>
      ) : (
        <p className="text-sm text-muted-foreground" role="status">
          {error
            ? t(
                'admin.ssoLock.noNumbers',
                'The numbers could not be read. You can still turn it off.'
              )
            : t('admin.ssoLock.counting', 'Counting who is affected')}
        </p>
      )}
      {numbers && numbers.owners_still_in === 0 && (
        <Alert variant="destructive">
          <AlertDescription>
            {t(
              'admin.ssoLock.noOwner',
              'No owner can get in. After this nobody can manage {name} until you send an owner a link to set a password.',
              names
            )}
            {data?.required && !stopRequiring && (
              <>
                {' '}
                {t(
                  'admin.ssoLock.noOwnerRequired',
                  'Single sign-on stays required, so that owner also needs to set up two-factor first. Or choose "Stop requiring single sign-on" below.'
                )}
              </>
            )}
          </AlertDescription>
        </Alert>
      )}
      {(data?.required || error) && (
        <div className="flex items-start gap-2">
          <Checkbox
            id={`${id}-stop`}
            checked={stopRequiring}
            onCheckedChange={(v) => setStopRequiring(v === true)}
            className="mt-0.5"
          />
          <Label htmlFor={`${id}-stop`} className="block font-normal">
            {t(
              'admin.ssoLock.stopRequiring',
              'Stop requiring single sign-on, so members can use their passwords'
            )}
          </Label>
        </div>
      )}
      <div className="space-y-2">
        <HintText className="text-sm font-medium" hint={whenToLock} srHint={whenToLock}>
          <span id={`${id}-after`}>{t('admin.ssoLock.afterwards', 'Afterwards')}</span>
        </HintText>
        <RadioGroup
          aria-labelledby={`${id}-after`}
          value={locked ? 'locked' : 'open'}
          onValueChange={(v) => setLocked(v === 'locked')}
        >
          <Choice
            id={`${id}-locked`}
            value="locked"
            label={t('admin.ssoLock.keepLocked', 'Keep it locked')}
            hint={t(
              'admin.ssoLock.keepLockedHint',
              'Until you unlock it, nobody can turn on a connection and directory provisioning is paused.'
            )}
          />
          <Choice
            id={`${id}-open`}
            value="open"
            label={t('admin.ssoLock.ownerMay', 'Do not lock')}
            hint={t(
              'admin.ssoLock.ownerMayHint',
              'For a fault: it stays off until it is proposed again and an owner approves.'
            )}
          />
        </RadioGroup>
        {!locked && data?.locked && (
          <p className="text-sm text-muted-foreground">
            {t('admin.ssoLock.alreadyLocked', 'It is locked already and stays locked.')}
          </p>
        )}
      </div>
    </AdminConfirmDialog>
  )
}

function Choice({
  id,
  value,
  label,
  hint,
}: {
  id: string
  value: string
  label: string
  hint: string
}) {
  return (
    <div className="flex items-start gap-2">
      <RadioGroupItem value={value} id={id} aria-describedby={`${id}-hint`} className="mt-0.5" />
      <div className="space-y-0.5">
        <Label htmlFor={id} className="font-normal">
          {label}
        </Label>
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      </div>
    </div>
  )
}
