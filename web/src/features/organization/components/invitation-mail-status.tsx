'use client'

import { useEffect, useState } from 'react'
import { CheckCircle2, Loader2, MailWarning } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'

import { followInvitationMail, type InvitationMail } from '../api/invitation-mail'
import { invitationMailText, invitationNeedsLink } from '../lib/invitation-mail-text'

/**
 * What became of the email of a new invitation: handed over to the mail
 * server, refused with a plain reason, or not known. When it did not leave, it
 * points to the link.
 */
export function InvitationMailStatus({
  tenantSlug,
  invitationId,
  email,
  hasLink,
}: {
  tenantSlug: string
  invitationId: string
  email: string
  /** The link is on screen below; otherwise it is in the Invitations list. */
  hasLink: boolean
}) {
  const { t } = useTranslation()
  const [mail, setMail] = useState<InvitationMail>({ state: 'sending' })

  useEffect(() => {
    const stop = new AbortController()
    void followInvitationMail(tenantSlug, invitationId, stop.signal).then((result) => {
      if (!stop.signal.aborted) setMail(result)
    })
    return () => stop.abort()
  }, [tenantSlug, invitationId])

  const { title, body } = invitationMailText(t, mail, email)
  const needsLink = invitationNeedsLink(mail)
  return (
    <Alert
      className={needsLink ? 'border-warning/40 bg-warning/10' : undefined}
      data-testid="invitation-mail"
      data-state={mail.state}
    >
      {mail.state === 'sending' ? (
        <Loader2 className="size-4 animate-spin" />
      ) : needsLink ? (
        <MailWarning className="size-4 text-warning" />
      ) : (
        <CheckCircle2 className="size-4" />
      )}
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <p>{body}</p>
        {needsLink && <p>{t(hasLink ? 'org.inviteMail.useLink' : 'org.inviteMail.useListLink')}</p>}
      </AlertDescription>
    </Alert>
  )
}
