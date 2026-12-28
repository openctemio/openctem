import type { useTranslation } from '@/context/i18n-provider'

import { INVITATION_MAIL_REASONS, type InvitationMail } from '../api/invitation-mail'

type TranslateFn = ReturnType<typeof useTranslation>['t']

/** The headline of the result, and what is known about it. */
export function invitationMailText(
  t: TranslateFn,
  mail: InvitationMail,
  email: string
): { title: string; body: string } {
  const title = t(`org.inviteMail.title.${mail.state}`, t('org.inviteMail.title.unknown'))
  if (mail.state === 'refused' || mail.state === 'given_up') {
    const known = INVITATION_MAIL_REASONS.find((r) => r === mail.reason) ?? 'failed'
    return {
      title,
      body: `${t(`org.inviteMail.reason.${known}`)} ${t(`org.inviteMail.body.${mail.state}`)}`,
    }
  }
  return {
    title,
    body: t(
      `org.inviteMail.body.${mail.state}`,
      t('org.inviteMail.body.unknown', undefined, { email }),
      {
        email,
      }
    ),
  }
}

/** The mail did not leave, or nobody can say that it did: the link is needed. */
export function invitationNeedsLink(mail: InvitationMail): boolean {
  return mail.state !== 'sending' && mail.state !== 'handed_over'
}
