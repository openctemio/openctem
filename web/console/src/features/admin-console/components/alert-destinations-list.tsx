'use client'

import { useId, useState } from 'react'
import { BellRing, Loader2, Mail, TriangleAlert } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsGroup, SettingsRow } from '@/features/shared'
import { formatLocalized } from '@/lib/format-date'
import { cn } from '@/lib/utils'
import { answerAlertDestination, testAlertDestination } from '../api/use-platform-settings'
import type { Translate } from '../lib/feed-status'
import type { AlertDestination, AlertResult } from '../types'

/** Where each destination is set up. */
const SETTINGS_HREF: Record<AlertDestination['id'], string> = {
  email: '/system/email',
  webhook: '#alert-webhook',
}

/** Why a message was not accepted, as the end of a sentence. */
function reasonText(r: AlertResult, t: Translate): string {
  switch (r.code) {
    case 'name_not_found':
      return t('admin.alerts.reason.nameNotFound', 'the host name was not found')
    case 'not_allowed':
      return t('admin.alerts.reason.notAllowed', 'the address is internal and not allowed')
    case 'refused':
      return t('admin.alerts.reason.refused', 'no connection could be made')
    case 'certificate':
      return t('admin.alerts.reason.certificate', 'its certificate is not trusted')
    case 'too_slow':
      return t('admin.alerts.reason.tooSlow', 'it did not answer in time')
    case 'limited':
      return t('admin.alerts.reason.limited', 'the receiver gets too many messages')
    case 'rejected':
      return t('admin.alerts.reason.rejected', 'the receiver answered HTTP {status}', {
        status: r.status ?? 0,
      })
    case 'sign_in':
      return t('admin.alerts.reason.signIn', 'the mail server refused the sign-in')
    case 'address_refused':
      return t('admin.alerts.reason.addressRefused', 'the mail server refused an address')
    default:
      return t('admin.alerts.reason.failed', 'the message was not accepted')
  }
}

/** The latest message, real or test. */
function latest(d: AlertDestination): { result: AlertResult; test: boolean } | null {
  const { last_message: message, last_test: test } = d
  if (test && (!message || Date.parse(test.at) >= Date.parse(message.at)))
    return { result: test, test: true }
  return message ? { result: message, test: false } : null
}

function lastResultText(d: AlertDestination, t: Translate, locale: string): string {
  const last = latest(d)
  if (!last) return t('admin.alerts.neverTested', 'No message sent yet.')
  const { result } = last
  const outcome =
    result.code !== 'accepted'
      ? reasonText(result, t)
      : d.id === 'email'
        ? t('admin.alerts.outcome.mailAccepted', 'accepted by the mail server')
        : t('admin.alerts.outcome.answered', 'answered')
  const params = { when: formatLocalized(result.at, locale, { time: true }), outcome }
  return last.test
    ? t('admin.alerts.lastTest', 'Last test {when}: {outcome}.', params)
    : t('admin.alerts.lastAlert', 'Last alert {when}: {outcome}.', params)
}

function brokenText(d: AlertDestination, t: Translate, locale: string): string {
  const last = latest(d)
  const reason =
    last && last.result.code !== 'accepted'
      ? reasonText(last.result, t)
      : t('admin.alerts.reason.notSeen', 'nobody saw the test message')
  return t('admin.alerts.brokenSince', 'Not working since {when}: {reason}.', {
    when: formatLocalized(d.broken_since, locale, { time: true }),
    reason,
  })
}

/** Where alerts go: each destination with its state, last result and test. */
export function AlertDestinationsList({
  destinations,
  canEdit,
  onChanged,
}: {
  destinations: AlertDestination[]
  canEdit: boolean
  onChanged: () => void
}) {
  const { t } = useTranslation()
  return (
    <SettingsGroup label={t('admin.alerts.destinations', 'Alert destinations')}>
      <ul>
        {destinations.map((d) => (
          <DestinationItem key={d.id} destination={d} canEdit={canEdit} onChanged={onChanged} />
        ))}
      </ul>
    </SettingsGroup>
  )
}

function DestinationItem({
  destination: d,
  canEdit,
  onChanged,
}: {
  destination: AlertDestination
  canEdit: boolean
  onChanged: () => void
}) {
  const { t, locale } = useTranslation()
  const id = useId()
  const [busy, setBusy] = useState<'test' | 'answer' | null>(null)
  const broken = d.state === 'broken'

  const run = async (what: 'test' | 'answer', call: () => Promise<unknown>) => {
    setBusy(what)
    try {
      await call()
    } catch (e) {
      toast.error(
        e instanceof Error
          ? e.message
          : t('admin.alerts.actionFailed', 'That did not work. Try again.')
      )
    } finally {
      setBusy(null)
      onChanged()
    }
  }

  const name =
    d.id === 'email' ? t('admin.alerts.email', 'Email') : t('admin.alerts.webhook', 'Webhook')
  const place =
    d.id === 'email'
      ? t('admin.alerts.allAdmins', 'All administrators, {count} people.', {
          count: d.recipients ?? 0,
        })
      : `${d.host ?? ''}.`
  const Icon = broken ? TriangleAlert : d.id === 'email' ? Mail : BellRing

  return (
    <li className="border-t border-border-subtle">
      <SettingsRow
        icon={
          <Icon
            className={cn(broken ? 'text-destructive' : d.state === 'working' && 'text-success')}
          />
        }
        label={name}
        labelId={`${id}-name`}
        hint={
          d.set ? (
            <>
              <span className="break-words">{place}</span>{' '}
              {d.state === 'off' && <span>{t('admin.alerts.off', 'Turned off.')} </span>}
              {broken ? (
                <span className="text-destructive">{brokenText(d, t, locale)}</span>
              ) : (
                <span>{lastResultText(d, t, locale)}</span>
              )}
            </>
          ) : (
            t('admin.alerts.notSetUp', 'Not set up.')
          )
        }
      >
        {canEdit && (
          <>
            {(broken || !d.set) && (
              <Button asChild variant="outline" size="sm">
                <Link
                  href={SETTINGS_HREF[d.id]}
                  id={`${id}-edit`}
                  aria-labelledby={`${id}-edit ${id}-name`}
                >
                  {d.set ? t('admin.alerts.edit', 'Edit') : t('admin.alerts.setUp', 'Set up')}
                </Link>
              </Button>
            )}
            {d.set && (
              <Button
                variant="outline"
                size="sm"
                id={`${id}-test`}
                aria-labelledby={`${id}-test ${id}-name`}
                disabled={busy !== null}
                onClick={() => void run('test', () => testAlertDestination(d.id))}
              >
                {busy === 'test' && <Loader2 className="animate-spin" aria-hidden />}
                {t('admin.alerts.testButton', 'Send test')}
              </Button>
            )}
          </>
        )}
      </SettingsRow>
      {canEdit && d.ask_seen && d.last_test && (
        <div
          role="group"
          aria-labelledby={`${id}-question`}
          className="mb-3.5 ms-7 flex flex-wrap items-center justify-between gap-3 rounded-md bg-muted px-3.5 py-3"
        >
          <p id={`${id}-question`} className="min-w-0 flex-[1_1_14rem] text-dense font-semibold">
            {d.id === 'email'
              ? t('admin.alerts.seenMail', 'Did you see the test message in your mailbox?')
              : t('admin.alerts.seenAt', 'Did you see the test message at {host}?', {
                  host: d.host ?? '',
                })}
          </p>
          <div className="flex gap-2">
            {[false, true].map((seen) => (
              <Button
                key={String(seen)}
                size="sm"
                variant={seen ? 'default' : 'outline'}
                disabled={busy !== null}
                onClick={() =>
                  void run('answer', () => answerAlertDestination(d.id, seen, d.last_test!.at))
                }
              >
                {seen ? t('admin.alerts.seen', 'Seen') : t('admin.alerts.notSeen', 'Not seen')}
              </Button>
            ))}
          </div>
        </div>
      )}
    </li>
  )
}
