'use client'

import { useState } from 'react'
import { Check, Clock, Copy, MailCheck, ShieldAlert } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import { useTranslation } from '@/context/i18n-provider'
import { copyToClipboard } from '@/lib/clipboard'
import { formatDateTime } from '@/lib/app-locale'
import { BreakText } from '@/features/shared/components/break-text'

/**
 * What the API returns after creating an account for someone (or re-issuing
 * their setup link): either it emailed them, or it hands back a one-time token
 * that only this screen ever shows.
 */
export interface SetupLinkOutcome {
  email_sent: boolean
  /**
   * The organization can send email but the send failed, and the link was
   * deliberately not returned (the platform console's first-owner bootstrap).
   * The person uses "Forgot password" on the sign-in page.
   */
  email_failed?: boolean
  setup_token?: string
  /**
   * The full set-password address, when the API builds it (the platform
   * console is another site, so it cannot use its own address).
   */
  setup_url?: string
  /** RFC3339 */
  setup_expires_at?: string
}

/**
 * `${origin}/set-password#token=...&email=...`: the page the user opens to
 * choose a password. It names the account for their password manager.
 */
export function buildSetupLink(token: string, origin?: string, email?: string): string {
  const base = origin ?? (typeof window !== 'undefined' ? window.location.origin : '')
  return `${base}/set-password#token=${encodeURIComponent(token)}${
    email ? `&email=${encodeURIComponent(email)}` : ''
  }`
}

function formatExpiry(iso?: string): string | null {
  if (!iso) return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  return formatDateTime(d, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

interface OneTimeSetupLinkProps {
  token: string
  /** The full address from the API; preferred over one built from this site. */
  url?: string
  expiresAt?: string
  /** Who the link is for (shown in the hand-over note). */
  email?: string
}

/**
 * Shows a one-time password-setup link with a copy button. The token is never
 * stored: once this view is closed it cannot be shown again (a new link has to
 * be issued, which invalidates this one).
 */
export function OneTimeSetupLink({ token, url, expiresAt, email }: OneTimeSetupLinkProps) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const link = url || buildSetupLink(token, undefined, email)
  const expiry = formatExpiry(expiresAt)
  const [handOverBefore = '', handOverAfter = ''] = t(
    'components.shared.setupLink.handOver',
    "Give this link to {who} over a trusted channel (in person, or a chat you know is theirs). Anyone who opens it can set the account's password.",
    { who: '\u0001' }
  ).split('\u0001')

  return (
    <div className="space-y-3">
      <div className="space-y-1.5">
        <p className="text-sm font-medium">
          {t('components.shared.setupLink.title', 'One-time setup link')}
        </p>
        <div className="flex min-w-0 items-center gap-2">
          <code
            className="min-w-0 flex-1 rounded bg-muted px-2 py-1.5 font-mono text-xs [overflow-wrap:anywhere] select-all"
            data-testid="setup-link"
          >
            <BreakText>{link}</BreakText>
          </code>
          <Button
            type="button"
            size="icon"
            variant="outline"
            aria-label={t('components.shared.setupLink.copy', 'Copy setup link')}
            onClick={async () => {
              if (await copyToClipboard(link)) setCopied(true)
            }}
          >
            {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
          </Button>
        </div>
      </div>
      <Alert className="border-warning/40 bg-warning/10">
        <ShieldAlert className="size-4 text-warning" />
        <AlertTitle>{t('components.shared.setupLink.shownOnce', 'Shown once')}</AlertTitle>
        <AlertDescription>
          <p>
            {handOverBefore}
            {email ? (
              <strong>{email}</strong>
            ) : (
              t('components.shared.setupLink.theUser', 'the user')
            )}
            {handOverAfter}
          </p>
          <p>
            {expiry
              ? t(
                  'components.shared.setupLink.expires',
                  'It works once and expires {expiry}. It will not be shown again; issue a new link if it is lost.',
                  { expiry }
                )
              : t(
                  'components.shared.setupLink.expiresNoDate',
                  'It works once and expires. It will not be shown again; issue a new link if it is lost.'
                )}
          </p>
        </AlertDescription>
      </Alert>
    </div>
  )
}

/**
 * The result of creating a user / issuing a setup link: "we emailed them", or
 * the one-time link when no email could be sent.
 */
export function SetupLinkResult({ outcome, email }: { outcome: SetupLinkOutcome; email: string }) {
  const { t } = useTranslation()
  if (outcome.setup_token) {
    return (
      <OneTimeSetupLink
        token={outcome.setup_token}
        url={outcome.setup_url}
        expiresAt={outcome.setup_expires_at}
        email={email}
      />
    )
  }
  if (outcome.email_failed) {
    return (
      <Alert variant="destructive">
        <MailCheck className="size-4" />
        <AlertTitle>{t('components.shared.setupLink.notSent', 'Setup email not sent')}</AlertTitle>
        <AlertDescription>
          {t(
            'components.shared.setupLink.failedBody',
            'The account for {email} was created, but the email with its setup link could not be sent. For security the link is not shown here. Once email works, {email} can use "Forgot password" on the sign-in page to set a password.',
            { email }
          )}
        </AlertDescription>
      </Alert>
    )
  }
  return (
    <Alert>
      <MailCheck className="size-4" />
      <AlertTitle>
        {outcome.email_sent
          ? t('components.shared.setupLink.sent', 'Setup email sent')
          : t('components.shared.setupLink.none', 'No setup link')}
      </AlertTitle>
      <AlertDescription>
        {outcome.email_sent
          ? t(
              'components.shared.setupLink.sentBody',
              '{email} has been emailed a link to set their password.',
              { email }
            )
          : t(
              'components.shared.setupLink.noneBody',
              'No email was sent and no setup link was returned. Issue a setup link for {email} from the user list.',
              { email }
            )}
      </AlertDescription>
    </Alert>
  )
}

/** "Pending setup": the account was created by an admin and has no password yet. */
export function PendingSetupBadge({ className }: { className?: string }) {
  const { t } = useTranslation()
  return (
    <span
      title={t(
        'labels.pendingSetup.hint',
        'Account created by an administrator; the user has not set a password yet'
      )}
      className="inline-flex"
    >
      <StatusLozenge
        tone="waiting"
        icon={Clock}
        label={t('labels.pendingSetup.label', 'Pending setup')}
        className={className}
      />
    </span>
  )
}
