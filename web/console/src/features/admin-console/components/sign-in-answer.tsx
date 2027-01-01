'use client'

import { TriangleAlert } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { formatDateTime, formatTime } from '@/lib/app-locale'
import { platformUserHref } from '../lib/console-links'
import { authProviderLabel } from '../lib/value-labels'
import type { SignInAnswerData } from '../types'

type Translate = ReturnType<typeof useTranslation>['t']

/** The time a lock ends, with the day when that is not today. */
function lockEnd(until: string): string {
  const d = new Date(until)
  return d.toDateString() === new Date().toDateString() ? formatTime(d) : formatDateTime(d)
}

/** The cause in plain words and what to do; undefined for a cause this console does not know. */
function words(t: Translate, a: SignInAnswerData): { title: string; next: string } | undefined {
  const provider = authProviderLabel(t, a.auth_provider ?? '')
  switch (a.cause) {
    case 'no_account':
      return {
        title: t('admin.users.why.noAccount', 'No account with this address'),
        next: t(
          'admin.users.why.noAccountNext',
          'Check the spelling with the person, or invite them to their organization.'
        ),
      }
    case 'blocked':
      return {
        title: t('admin.users.why.blocked', 'This account is blocked'),
        next: t(
          'admin.users.why.blockedNext',
          'No sign-in works until an administrator unblocks it.'
        ),
      }
    case 'locked':
      return {
        title: a.locked_until
          ? t('admin.users.why.locked', 'Locked until {time} after several wrong tries', {
              time: lockEnd(a.locked_until),
            })
          : t('admin.users.why.lockedNoTime', 'Locked after several wrong tries'),
        next: t(
          'admin.users.why.lockedNext',
          'Until then, sign-ins from places this person has not used are refused. Wait, unlock the account, or give the person a reset link.'
        ),
      }
    case 'uses_provider':
      return {
        title: t('admin.users.why.provider', 'This account signs in with {provider}', { provider }),
        next: t(
          'admin.users.why.providerNext',
          'It has no password here. Ask the person to use the {provider} button on the sign-in page.',
          { provider }
        ),
      }
    case 'uses_organization':
      return {
        title: t('admin.users.why.organization', 'This account signs in through its organization'),
        next: t(
          'admin.users.why.organizationNext',
          "It has no password here. Ask the person to use their organization's sign-in."
        ),
      }
    case 'password_not_set':
      return {
        title: t('admin.users.why.noPassword', 'No password has been set for this account'),
        next: t(
          'admin.users.why.noPasswordNext',
          'Give the person a reset link so that they can set one.'
        ),
      }
    case 'email_not_verified':
      return {
        title: t('admin.users.why.notVerified', 'The address is not verified'),
        next: a.email_delivery
          ? t('admin.users.why.notVerifiedNext', 'Send the verification email again.')
          : t(
              'admin.users.why.notVerifiedNoEmail',
              'This server cannot send email. A platform owner can mark the address as verified.'
            ),
      }
    case 'other_sign_in_refused':
      return {
        title: t(
          'admin.users.why.otherRefused',
          'This account has a password, but another sign-in was refused'
        ),
        next: t(
          'admin.users.why.otherRefusedNext',
          'Ask the person to sign in with the password, then link the other sign-in under Account > Security.'
        ),
      }
    case 'wrong_password':
      return {
        title: t('admin.users.why.wrongPassword', 'The last try had a wrong password'),
        next: t(
          'admin.users.why.wrongPasswordNext',
          'Give the person a reset link, or ask them to show the password while they type it.'
        ),
      }
    case 'wrong_code':
      return {
        title: t('admin.users.why.wrongCode', 'The password was right, the code was wrong'),
        next: t(
          'admin.users.why.wrongCodeNext',
          "Check the clock of the person's phone, or let them use a backup code."
        ),
      }
    case 'nothing_found':
      return {
        title: t('admin.users.why.nothing', 'Nothing stops this account from signing in'),
        next: t(
          'admin.users.why.nothingNext',
          'Compare the address the person types with this one. They may have typed another.'
        ),
      }
  }
  return undefined
}

/** How the refused tries of one kind were made, and how often. */
function triedText(t: Translate, reason: string, tries: number): string {
  const count = { count: tries }
  switch (reason) {
    case 'password_no_local_password':
      return t(
        'admin.users.why.tried.password',
        'Tried a password {count, plural, one {once} other {# times}}',
        count
      )
    case 'social_sign_up_closed':
      return t(
        'admin.users.why.tried.signUpClosed',
        'Tried Google, Microsoft or GitHub {count, plural, one {once} other {# times}}, which may not create an account here',
        count
      )
    case 'social_use_organization':
      return t(
        'admin.users.why.tried.useOrganization',
        "Tried Google, Microsoft or GitHub {count, plural, one {once} other {# times}}, but this address must use its organization's sign-in",
        count
      )
    case 'social_other_sign_in':
      return t(
        'admin.users.why.tried.otherSignIn',
        'Tried Google, Microsoft or GitHub {count, plural, one {once} other {# times}}, which is not linked to this account',
        count
      )
    case 'social_address_unproven':
      return t(
        'admin.users.why.tried.unproven',
        'Tried Google, Microsoft or GitHub {count, plural, one {once} other {# times}}, but the provider did not confirm the address',
        count
      )
    case 'reset_no_account':
    case 'reset_other_sign_in':
      return t(
        'admin.users.why.tried.reset',
        'Asked for a new password {count, plural, one {once} other {# times}}, no email was sent',
        count
      )
    case 'reset_domain_lapsed':
      return t(
        'admin.users.why.tried.resetLapsed',
        'Asked for a new password {count, plural, one {once} other {# times}}, no email was sent because the email domain is no longer verified',
        count
      )
  }
  return t(
    'admin.users.why.tried.other',
    'Refused {count, plural, one {once} other {# times}}',
    count
  )
}

/**
 * Why an address cannot sign in: the cause, what to do next, and the refused
 * tries. In the Users list it stands above the account, or in place of the
 * empty table; on the account's page the failure on the account is a field of
 * its own and is not repeated here.
 */
export function SignInAnswer({
  answer,
  linkToAccount = false,
}: {
  answer: SignInAnswerData
  /** In the list: a way to the account, and its last counted failure. */
  linkToAccount?: boolean
}) {
  const { t } = useTranslation()
  const text = words(t, answer)
  if (!text) return null
  const showFailure = linkToAccount && !!answer.last_failure_at
  const noTries = answer.records_available && answer.refused.length === 0 && !answer.last_failure_at
  // The padding is the content's: an empty table takes a card's own away.
  return (
    <Card role="status" data-testid="sign-in-answer" className="py-0">
      <CardContent className="grid gap-x-8 py-6 gap-y-3 text-start text-body whitespace-normal md:grid-cols-2">
        <h3 className="text-card-title md:col-span-2">{text.title}</h3>
        <div className="space-y-3">
          <p>{text.next}</p>
          {answer.may_be_hidden && (
            <p className="text-muted-foreground">
              {t(
                'admin.users.why.mayBeHidden',
                'It may also belong to a console administrator. Only a platform owner sees those accounts.'
              )}
            </p>
          )}
          {linkToAccount && answer.account_id && (
            <Button asChild variant="outline" size="sm" className="max-md:w-full">
              <Link href={platformUserHref(answer.account_id)}>
                {t('admin.users.why.open', 'Open the account')}
              </Link>
            </Button>
          )}
        </div>
        <div className="space-y-2">
          {showFailure && (
            <p>
              {t('admin.users.why.lastFailure', 'Last wrong password or code')}{' '}
              <span className="text-muted-foreground">
                <RelativeTime date={answer.last_failure_at} past />
              </span>
            </p>
          )}
          {answer.refused.length > 0 && (
            <ul className="space-y-2">
              {answer.refused.map((r) => (
                <li key={r.reason}>
                  {triedText(t, r.reason, r.tries)}
                  <span className="block text-dense text-muted-foreground">
                    {t('admin.users.why.last', 'Last')} <RelativeTime date={r.last_at} past />
                    {r.tries > 1 && (
                      <>
                        {t('admin.users.why.first', ', first')}{' '}
                        <RelativeTime date={r.first_at} past />
                      </>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          )}
          {noTries && (
            // empty-state-ok: one result of the answer, beside its cause
            <p className="text-muted-foreground">
              {t(
                'admin.users.why.noTries',
                'No refused try in the last {days, plural, one {# day} other {# days}}',
                { days: answer.kept_days }
              )}
            </p>
          )}
          {(!answer.records_available || !answer.records_complete) && (
            <p className="flex items-start gap-1.5 text-warning">
              <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
              <span>
                {answer.records_available
                  ? t(
                      'admin.users.why.incomplete',
                      'Some tries were not recorded, for example because too many came in. There may have been more.'
                    )
                  : t('admin.users.why.unavailable', 'The refused tries could not be read.')}
              </span>
            </p>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
