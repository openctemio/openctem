'use client'

/**
 * Where the values of the organization's own app are entered and tested. The
 * return address is shown from the server's answer and never typed; when the
 * server, the web and the browser do not agree on it, nothing is offered to
 * send or save.
 */

import { useId, type ClipboardEvent, type FormEvent, type ReactNode } from 'react'
import { Loader2, TriangleAlert } from 'lucide-react'

import { CopyableValue } from '@/components/copyable-value'
import Link from '@/components/link'
import { PasswordInput } from '@/components/password-input'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useBrand } from '@/context/brand-provider'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { safeHref } from '@/lib/safe-href'
import { useTranslation } from '@/context/i18n-provider'

import { buildHandoverMessage } from '../lib/handover-message'
import { checkReturnAddress, type ReturnAddress } from '../lib/return-address'
import { ExpiryDateField } from './expiry-date-field'
import { HandoverBlock } from './handover-block'
import { TestFailedDialog } from './test-failed-dialog'
import { PROVIDER_LABEL, type Draft, type SSOProvider } from './types'
import { useDraftForm } from './use-draft-form'
import { useWebReturnAddress } from './use-web-return-address'

export function ProviderSetupDialog({
  provider,
  draft,
  orgName,
  serverAddress,
  onClose,
  onChanged,
}: {
  provider: SSOProvider
  draft: Draft | undefined
  orgName: string
  serverAddress: string
  onClose: () => void
  onChanged: () => void
}) {
  const { t, locale } = useTranslation()
  const brand = useBrand()
  const id = useId()
  const microsoft = provider === 'entra_id'
  const name = PROVIDER_LABEL[provider]
  const form = useDraftForm({ provider, draft, onChanged, onClose })
  const web = useWebReturnAddress(provider)
  const address =
    web === undefined
      ? null
      : checkReturnAddress({
          provider,
          server: serverAddress,
          web,
          here: window.location.origin,
        })
  const busy = form.phase === 'starting' || form.phase === 'pending'

  const close = () => {
    form.stopTest()
    onChanged()
    onClose()
  }

  if (form.failure) {
    return (
      <TestFailedDialog
        provider={provider}
        result={form.failure}
        onLater={close}
        onEdit={form.dismissFailure}
      />
    )
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (address?.kind === 'ok' && form.complete && !busy) void form.submit()
  }

  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    if (form.pasteReply(e.clipboardData.getData('text'))) e.preventDefault()
  }

  const idField = (
    field: string,
    label: string,
    value: string,
    onChange: (v: string) => void,
    problem?: string
  ) => (
    <div className="space-y-2">
      <Label htmlFor={`${id}-${field}`}>{label}</Label>
      <Input
        id={`${id}-${field}`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onPaste={onPaste}
        disabled={busy}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        className="font-mono"
        aria-invalid={problem ? true : undefined}
        aria-describedby={problem ? `${id}-${field}-problem` : undefined}
      />
      {problem && (
        <p id={`${id}-${field}-problem`} className="text-destructive text-sm">
          {problem}
        </p>
      )}
    </div>
  )

  return (
    <Dialog open onOpenChange={(open) => !open && close()}>
      <DialogContent size="md">
        <DialogForm onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>
              {t('settings.ssoSetup.form.title', 'Set up {provider}', { provider: name })}
            </DialogTitle>
          </DialogHeader>
          <DialogBody className="space-y-4">
            <AddressProblem address={address} provider={name} />
            {address && (address.kind === 'ok' || address.kind === 'other_origin') && (
              <CopyableValue
                label={t('settings.ssoSetup.address.label', 'Return address')}
                value={address.address}
              />
            )}
            {address?.kind === 'ok' && (
              <>
                <HandoverBlock
                  provider={provider}
                  message={buildHandoverMessage({
                    provider,
                    org: orgName,
                    host: new URL(address.address).host,
                    address: address.address,
                    locale,
                    product: brand.name,
                  })}
                />
                <hr />
                <PasteNote provider={provider} paste={form.paste} />
                {microsoft &&
                  idField(
                    'directory',
                    t('settings.ssoSetup.directoryId', 'Directory (tenant) ID'),
                    form.directoryId,
                    form.setDirectoryId
                  )}
                {idField(
                  'client',
                  t('settings.ssoSetup.clientId', 'Client ID'),
                  form.clientId,
                  form.setClientId,
                  form.googleIdWrong
                    ? t(
                        'settings.ssoSetup.paste.googleSuffix',
                        'This ID must end with .apps.googleusercontent.com.'
                      )
                    : undefined
                )}
                <div className="space-y-2">
                  <Label htmlFor={`${id}-secret`}>
                    {t('settings.ssoSetup.secret', 'Client secret')}
                  </Label>
                  <PasswordInput
                    id={`${id}-secret`}
                    value={form.secret}
                    onChange={(e) => form.setSecret(e.target.value)}
                    disabled={busy}
                    autoComplete="off"
                    aria-describedby={`${id}-secret-hint`}
                    aria-invalid={form.secretIsId ? true : undefined}
                  />
                  <div id={`${id}-secret-hint`} className="space-y-1 text-sm">
                    {form.secretIsId && (
                      <p className="text-destructive">
                        {t(
                          'settings.ssoSetup.paste.secretId',
                          'This is the Secret ID, not the secret. Copy the Value column.'
                        )}
                      </p>
                    )}
                    <p className="text-muted-foreground">
                      {form.keepsSecret
                        ? t('settings.ssoSetup.keepSecret', 'Leave empty to keep the saved secret.')
                        : t(
                            'settings.ssoSetup.secretChannel',
                            'Never by mail or chat. Use a password manager, or let them type it here.'
                          )}
                    </p>
                  </div>
                </div>
                {microsoft && (
                  <ExpiryDateField
                    id={`${id}-expires`}
                    label={t('settings.ssoSetup.expires', 'Secret expires on (optional)')}
                    value={form.expiresOn}
                    onChange={form.setExpiresOn}
                  />
                )}
              </>
            )}
            {busy && (
              <div role="status" className="space-y-1">
                <p className="flex items-center gap-2 text-body">
                  <Loader2 className="size-4 animate-spin" aria-hidden />
                  {t('admin.samlTest.waiting', 'Waiting for {provider}…', { provider: name })}
                </p>
                {microsoft && (
                  <p className="text-muted-foreground text-sm">
                    {t(
                      'settings.ssoSetup.form.microsoftError',
                      'An error at Microsoft? Check both IDs and the return address.'
                    )}
                  </p>
                )}
              </div>
            )}
          </DialogBody>
          <DialogSubmitError message={form.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={busy ? form.stopTest : close}>
              {t('settings.ssoSetup.cancel', 'Cancel')}
            </Button>
            {address?.kind === 'ok' && (
              <Button type="submit" disabled={!form.complete || busy}>
                {t('settings.ssoSetup.form.saveAndTest', 'Save and test')}
              </Button>
            )}
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

function AddressProblem({
  address,
  provider,
}: {
  address: ReturnAddress | null
  provider: string
}) {
  const { t } = useTranslation()
  if (!address || address.kind === 'ok') return null

  let text: string
  let action: ReactNode = null
  switch (address.kind) {
    case 'missing':
      text = t(
        'settings.ssoSetup.address.missing',
        "The server's public address is not set correctly. Ask your platform administrator to give APP_URL and NEXT_PUBLIC_APP_URL the same value."
      )
      break
    case 'not_https':
      text = t(
        'settings.ssoSetup.address.https',
        '{provider} accepts only https addresses. Ask your platform administrator to turn on https.',
        { provider }
      )
      break
    case 'google_host':
      text = t(
        'settings.ssoSetup.address.google',
        'Google does not accept this address. It needs a public domain name.'
      )
      break
    case 'other_origin':
      text = t(
        'settings.ssoSetup.address.otherOrigin',
        'You opened this at {b}, but sign-in returns to {a}. Continue there.',
        { b: address.here, a: address.host }
      )
      action = (
        <Button asChild size="sm" variant="outline">
          <Link
            href={
              safeHref(`${address.origin}${window.location.pathname}${window.location.search}`) ??
              '#'
            }
          >
            {t('settings.ssoSetup.address.open', 'Open {a}', { a: address.host })}
          </Link>
        </Button>
      )
  }
  return (
    <Alert>
      <TriangleAlert className="size-4" aria-hidden />
      <AlertDescription className="space-y-2">
        <p>{text}</p>
        {action}
      </AlertDescription>
    </Alert>
  )
}

/** The line above the fields: how to paste the reply, or what a paste did. */
function PasteNote({
  provider,
  paste,
}: {
  provider: SSOProvider
  paste: ReturnType<typeof useDraftForm>['paste']
}) {
  const { t } = useTranslation()
  let text =
    provider === 'entra_id'
      ? t(
          'settings.ssoSetup.paste.hintMicrosoft',
          'Got the reply? Paste all of it into the first box. You can close this and come back.'
        )
      : t(
          'settings.ssoSetup.paste.hintGoogle',
          'Got the reply? Paste it into the first box. You can close this and come back.'
        )
  if (paste?.kind === 'problem') {
    text =
      paste.problem === 'same'
        ? t(
            'settings.ssoSetup.paste.same',
            'These two IDs are the same. Copy them again from the Overview page.'
          )
        : t(
            'settings.ssoSetup.paste.ambiguous',
            'It is not clear which ID is which. Paste them one by one.'
          )
  } else if (paste?.kind === 'fill' && (paste.clientId || paste.directoryId)) {
    text =
      paste.clientId && paste.directoryId && paste.expiresOn
        ? t(
            'settings.ssoSetup.paste.filledAll',
            'Filled in from the reply: 2 IDs and the expiry date.'
          )
        : t('settings.ssoSetup.paste.filled', 'Filled in from the reply.')
  }
  return (
    <div className="space-y-2">
      <p role="status" className="text-muted-foreground text-sm">
        {text}
      </p>
      {paste?.containsSecret && (
        // submit-error-ok: a warning about what was pasted
        <Alert variant="destructive">
          <AlertDescription>
            {t(
              'settings.ssoSetup.paste.holdsSecret',
              'The reply contains the secret. Ask them to delete it and create a new one.'
            )}
          </AlertDescription>
        </Alert>
      )}
    </div>
  )
}
