'use client'

/**
 * The rows of the sign-in setups that are not turned on yet, and the one that
 * starts a new setup. The page embeds this and reads the settings again when
 * `onChanged` is called.
 */

import { useEffect, useState } from 'react'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { ToneChip } from '@/components/ui/tone-chip'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { SettingsRow } from '@/features/shared/components/settings-fields'
import { useDisplayUser } from '@/hooks/use-display-user'
import { toast } from 'sonner'

import type { OrganizationSSO } from '../types'
import { discardDraft } from './api'
import { ProviderSetupDialog } from './provider-setup-dialog'
import { isGone, refusalText } from './refusals'
import { SetupKindDialog } from './setup-kind-dialog'
import { TurnOnDialog } from './turn-on-dialog'
import { TwoFactorFirstDialog } from './two-factor-first-dialog'
import type { Draft, SSOProvider, TurnOnWay } from './types'
import { whenText } from './when'

const PROVIDERS: SSOProvider[] = ['entra_id', 'google_workspace']

export type OwnSignInData = Pick<
  OrganizationSSO,
  'setup' | 'drafts' | 'return_addresses' | 'connections'
> & {
  /** Sent to owners only. */
  turn_on?: TurnOnWay
}

type Open =
  | { kind: 'choose' }
  | { kind: 'edit'; provider: SSOProvider }
  // The way is kept as it was when the review was opened: reading the page again
  // after a turn-on must not swap the dialog under the recovery codes.
  | { kind: 'review'; draft: Draft; way: TurnOnWay; resume?: boolean }
  | { kind: 'discard'; draft: Draft }

export function OwnSignInSetup({
  data,
  isOwner,
  onChanged,
}: {
  data: OwnSignInData
  isOwner: boolean
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const user = useDisplayUser()
  const [open, setOpen] = useState<Open | null>(null)
  // When the page was opened. A test that runs out later is refused by the server.
  const [openedAt] = useState(() => Date.now())
  const orgName = currentTenant?.name ?? ''
  const { allowed } = data.setup
  const free = PROVIDERS.filter((p) => !data.drafts.some((d) => d.provider === p))
  const close = () => setOpen(null)

  // Back from signing in again, or from setting up a code: the same setup opens.
  useEffect(() => {
    const url = new URL(window.location.href)
    const id = url.searchParams.get('turn_on')
    if (!id) return
    url.searchParams.delete('turn_on')
    window.history.replaceState(window.history.state, '', `${url.pathname}${url.search}`)
    const draft = data.drafts.find((d) => d.id === id)
    if (draft && isOwner && data.turn_on) {
      setOpen({ kind: 'review', draft, way: data.turn_on, resume: true })
    }
    // Once, with what the page was opened with.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const title = (provider: string) =>
    provider === 'entra_id'
      ? t('settings.ssoSetup.kind.entra', 'Microsoft, with your own app')
      : 'Google Workspace' // i18n-ok: product name

  const row = (draft: Draft) => {
    const tested =
      draft.test?.status === 'passed' && new Date(draft.test.expires_at).getTime() > openedAt
    const mine = !!user?.name && draft.prepared_by === user.name
    let chip = null
    let hint = t('settings.ssoSetup.row.nobody', 'Nobody can use it yet.')
    if (tested && draft.test) {
      if (!isOwner) {
        chip = (
          <ToneChip
            tone="caution"
            label={t('settings.ssoSetup.row.waitingOwner', 'Waiting for an owner')}
          />
        )
        hint = t(
          'settings.ssoSetup.row.waitingOwnerText',
          'Test passed {when}. The owners have been told. Nobody can use it yet.',
          { when: whenText(t, draft.test.at) }
        )
      } else if (mine) {
        chip = <ToneChip tone="ok" label={t('settings.ssoSetup.row.passed', 'Test passed')} />
      } else {
        chip = (
          <ToneChip
            tone="caution"
            label={t('settings.ssoSetup.row.waitingYou', 'Waiting for your approval')}
          />
        )
        hint = t(
          'settings.ssoSetup.row.preparedBy',
          'Prepared by {name}, {when}. Nobody can use it yet.',
          { when: whenText(t, draft.prepared_at), name: draft.prepared_by }
        )
      }
    }
    const review = allowed && isOwner && tested
    return (
      <SettingsRow key={draft.id} label={title(draft.provider)} hint={<>{hint}</>}>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {chip}
          <Button variant="ghost" size="sm" onClick={() => setOpen({ kind: 'discard', draft })}>
            {t('settings.ssoSetup.discard', 'Discard')}
          </Button>
          {allowed && (
            <Button
              variant={review ? 'ghost' : 'outline'}
              size="sm"
              onClick={() => setOpen({ kind: 'edit', provider: draft.provider as SSOProvider })}
            >
              {t('settings.ssoSetup.edit', 'Edit')}
            </Button>
          )}
          {review && (
            <Button
              size="sm"
              onClick={() =>
                setOpen({ kind: 'review', draft, way: data.turn_on ?? { way: 'set_up' } })
              }
            >
              {t('settings.ssoSetup.review.open', 'Review')}
            </Button>
          )}
        </div>
      </SettingsRow>
    )
  }

  const discard = async (draft: Draft) => {
    try {
      await discardDraft(draft.id, draft.revision)
    } catch (err) {
      if (!isGone(err)) toast.error(refusalText(t, err))
    }
    close()
    onChanged()
  }

  return (
    <>
      {data.drafts.map(row)}
      {allowed && free.length > 0 && (
        <SettingsRow
          label={t('settings.ssoSetup.row.add', 'Microsoft or Google Workspace')}
          hint={t('settings.ssoSetup.row.addHint', 'With your own app.')}
        >
          <Button variant="outline" size="sm" onClick={() => setOpen({ kind: 'choose' })}>
            {isOwner
              ? t('settings.ssoSetup.setUp', 'Set up')
              : t('settings.ssoSetup.prepare', 'Prepare')}
          </Button>
        </SettingsRow>
      )}

      {open?.kind === 'choose' && (
        <SetupKindDialog
          providers={free}
          onCancel={close}
          onContinue={(provider) => setOpen({ kind: 'edit', provider })}
        />
      )}
      {open?.kind === 'edit' && (
        <ProviderSetupDialog
          provider={open.provider}
          draft={data.drafts.find((d) => d.provider === open.provider)}
          orgName={orgName}
          serverAddress={data.return_addresses[open.provider]}
          onClose={close}
          onChanged={onChanged}
        />
      )}
      {open?.kind === 'review' &&
        (open.way.way === 'set_up' && open.way.first !== 'mail' ? (
          <TwoFactorFirstDialog draftId={open.draft.id} onCancel={close} />
        ) : (
          <TurnOnDialog
            draft={open.draft}
            orgName={orgName}
            way={open.way}
            connected={!data.setup.locked && data.connections.some((c) => c.on)}
            resume={open.resume}
            onClose={close}
            onChanged={onChanged}
          />
        ))}
      {open?.kind === 'discard' && (
        <ConfirmDialog
          open
          onOpenChange={(next) => !next && close()}
          title={t('settings.ssoSetup.discardTitle', 'Discard this setup?')}
          desc={t('settings.ssoSetup.discardText', 'What you entered is deleted.')}
          confirmText={t('settings.ssoSetup.discard', 'Discard')}
          destructive
          handleConfirm={() => void discard(open.draft)}
        />
      )}
    </>
  )
}
