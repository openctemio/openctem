'use client'

import { useTranslation } from '@/context/i18n-provider'
import Link from '@/components/link'
import { useEffect, useState, type FormEvent } from 'react'
import { Check, Copy, Loader2, Plus, UserCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  DialogBody,
  DialogForm,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { copyToClipboard } from '@/lib/clipboard'
import { provisionAdministrator, requestAdminPromotion } from '../api/use-admin-users'
import { assignPlatformRole, usePlatformRoles } from '../api/use-platform-roles'
import { useEmailSettings } from '../api/use-email-settings'
import { AdminApiError } from '@console/lib/admin-api/client'
import { isSecondApprovalNeeded } from '@console/lib/admin-api/second-approval'
import type { AdminRole } from '../types'
import { roleName } from '../lib/role-name'
import { BreakText } from '@/features/shared/components/break-text'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { MailText } from './mail-text'

export const ADMIN_ROLE_OPTIONS: {
  value: AdminRole
  hintKey: string
}[] = [
  {
    value: 'super_admin',
    hintKey: 'admin.createAdminDialog.superAdminHint',
  },
  {
    value: 'ops_admin',
    hintKey: 'admin.createAdminDialog.operationsAdminHint',
  },
  {
    value: 'readonly',
    hintKey: 'admin.createAdminDialog.readOnlyAdminHint',
  },
]

/** What became of the additional role that was chosen with the invitation. */
interface RoleGift {
  key: string
  /** not_asked: it needs a second approval, and none was asked for (yet). */
  result: 'giving' | 'given' | 'asked' | 'not_asked' | 'not_given'
}

/**
 * Invite someone as a platform administrator. They are e-mailed a single-use
 * link to choose their own password; no password is ever shown. Without
 * platform e-mail the link is shown here once (the API decides when that is
 * allowed).
 *
 * When the email already has an account, the dialog offers to promote that
 * account instead: it must have two-step sign-in on, the person accepts with
 * their own sign-in and a fresh code, and every console sign-in of theirs
 * alerts the other administrators. Never for an emergency access account.
 */
export function CreateAdminDialog({ onCreated }: { onCreated: () => void }) {
  const { t } = useTranslation()

  const [open, setOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  // A base role, or an additional one: that person starts as read-only and is
  // given the role right after the account exists.
  const [role, setRole] = useState<string>('readonly')
  const [roleGift, setRoleGift] = useState<RoleGift | null>(null)
  const [breakGlass, setBreakGlass] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<{
    email: string
    link?: string
    emailed: boolean
    failed: boolean
  } | null>(null)
  const [copied, setCopied] = useState(false)
  // The email has an account: offer to promote it instead.
  const [offerPromotion, setOfferPromotion] = useState(false)
  const [reason, setReason] = useState('')
  const [reasonError, setReasonError] = useState<string | null>(null)
  const [promoted, setPromoted] = useState<string | null>(null)
  // A promotion link goes to the account's inbox and is never shown to the
  // requester, so without platform email there is nothing to press. Unknown
  // (still loading, or unreadable) does not block: the API decides.
  const { data: emailSettings } = useEmailSettings()
  const cannotEmail = emailSettings?.enabled === false
  const { data: catalog } = usePlatformRoles(open)
  const extraRoles = (catalog?.roles ?? []).filter((r) => !r.base)
  const extraRole = breakGlass ? undefined : extraRoles.find((r) => r.key === role)
  const baseRole = extraRole ? 'readonly' : (role as AdminRole)
  const roleHint = extraRole
    ? t(`admin.platformRoleDesc.${extraRole.key}`, extraRole.description)
    : t(
        ADMIN_ROLE_OPTIONS.find((o) => o.value === (breakGlass ? 'super_admin' : role))?.hintKey ??
          ''
      )
  const [focusEmail, setFocusEmail] = useState(false)
  useEffect(() => {
    if (focusEmail && !offerPromotion) {
      document.getElementById('adm-email')?.focus()
      setFocusEmail(false)
    }
  }, [focusEmail, offerPromotion])

  const close = () => {
    setOpen(false)
    setEmail('')
    setName('')
    setRole('readonly')
    setRoleGift(null)
    setBreakGlass(false)
    setError(null)
    setCreated(null)
    setCopied(false)
    setOfferPromotion(false)
    setReason('')
    setPromoted(null)
  }

  // The approval dialog takes over: nothing went wrong here. What was typed
  // stays for the repeat after the approval.
  const makeWay = () => {
    setOpen(false)
    setError(null)
  }

  const promote = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!reason.trim()) {
      setReasonError(t('admin.createAdminDialog.reasonRequired', 'Enter a reason.'))
      const form = e.currentTarget
      focusFirstInvalid(form)
      return
    }
    setReasonError(null)
    setBusy(true)
    setError(null)
    try {
      const res = await requestAdminPromotion({
        email: email.trim(),
        role: baseRole,
        reason: reason.trim(),
      })
      setPromoted(res.email)
      onCreated()
    } catch (err) {
      if (isSecondApprovalNeeded(err)) {
        makeWay()
        return
      }
      setError(
        err instanceof AdminApiError
          ? err.message
          : t('admin.createAdminDialog.promoteFailed', 'Could not send the promotion')
      )
    } finally {
      setBusy(false)
    }
  }

  // The invitation and its one-time link are on screen by now: whatever comes
  // of the role is said there, and never hides them.
  const giveRole = async (adminId: string, key: string, linkOnScreen: boolean) => {
    setRoleGift({ key, result: 'giving' })
    try {
      await assignPlatformRole(adminId, key, reason.trim(), {
        keepPage: linkOnScreen,
        onSent: () => setRoleGift({ key, result: 'asked' }),
      })
      setRoleGift({ key, result: 'given' })
      onCreated()
    } catch (err) {
      setRoleGift({ key, result: isSecondApprovalNeeded(err) ? 'not_asked' : 'not_given' })
    }
  }

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (extraRole && !reason.trim()) {
      setReasonError(t('admin.createAdminDialog.reasonRequired', 'Enter a reason.'))
      focusFirstInvalid(e.currentTarget)
      return
    }
    setBusy(true)
    setError(null)
    setRoleGift(null)
    try {
      const res = await provisionAdministrator({
        email: email.trim(),
        name: name.trim(),
        // A break-glass account must be able to fix anything.
        role: breakGlass ? 'super_admin' : baseRole,
        break_glass: breakGlass,
      })
      setCreated({
        email: res.admin.email,
        link: res.invitation_url,
        emailed: res.invitation_emailed,
        failed: !!res.invitation_failed,
      })
      onCreated()
      if (extraRole) await giveRole(res.admin.id, extraRole.key, !!res.invitation_url)
    } catch (err) {
      if (isSecondApprovalNeeded(err)) {
        makeWay()
        return
      }
      if (err instanceof AdminApiError && err.code === 'EMAIL_HAS_ACCOUNT' && !breakGlass) {
        setOfferPromotion(true)
        return
      }
      setError(
        err instanceof AdminApiError
          ? err.message
          : t('admin.createAdminDialog.createFailed', 'Could not create the administrator')
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next) setOpen(true)
        // The answer about the role must land on this administrator.
        else if (roleGift?.result !== 'giving') close()
      }}
    >
      <DialogTrigger asChild>
        <Button size="sm">
          <Plus className="me-2 size-4" />
          {t('admin.createAdminDialog.newAdministrator', 'New administrator')}
        </Button>
      </DialogTrigger>
      <DialogContent size="sm">
        {promoted ? (
          <>
            <DialogHeader>
              <DialogTitle>
                {t('admin.createAdminDialog.promotionSent', 'Promotion sent')}
              </DialogTitle>
              <DialogDescription>
                {t(
                  'admin.createAdminDialog.promotionSentBody',
                  'We emailed {email}. They become an administrator after they accept with their own sign-in and 2FA code, within 72 hours.',
                  { email: promoted }
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody />
            <DialogFooter>
              <Button onClick={close}>{t('admin.createAdminDialog.done', 'Done')}</Button>
            </DialogFooter>
          </>
        ) : offerPromotion ? (
          <DialogForm onSubmit={promote}>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <UserCheck className="size-5" />
                {t('admin.createAdminDialog.promoteTitle', 'Promote existing account')}
              </DialogTitle>
              <DialogDescription>
                {t(
                  'admin.createAdminDialog.emailHasAccount',
                  'This email already has an account. Promote it instead?'
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <div className="space-y-4 py-4">
                {cannotEmail && (
                  <div role="alert" className="space-y-3 rounded-md border border-warning/40 p-3">
                    <p className="font-medium">
                      {t(
                        'admin.createAdminDialog.emailOffTitle',
                        'This platform cannot send email.'
                      )}
                    </p>
                    <p className="text-body">
                      {t(
                        'admin.createAdminDialog.emailOffText',
                        'The link is sent to their inbox and is never shown here. Without email, a different address is needed.'
                      )}
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <Button asChild size="sm">
                        <Link href="/system/email">
                          {t('admin.createAdminDialog.setUpEmail', 'Set up email')}
                        </Link>
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setOfferPromotion(false)
                          setError(null)
                          setFocusEmail(true)
                        }}
                      >
                        {t('admin.createAdminDialog.useAnotherAddress', 'Use another address')}
                      </Button>
                    </div>
                  </div>
                )}
                <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-2 text-body">
                  <dt className="text-muted-foreground">
                    {t('admin.createAdminDialog.email', 'Email')}
                  </dt>
                  <dd className="min-w-0 break-words">
                    <BreakText>{email.trim()}</BreakText>
                  </dd>
                  <dt className="text-muted-foreground">
                    {t('admin.createAdminDialog.role', 'Role')}
                  </dt>
                  <dd>
                    {roleName(t, baseRole)}
                    {!extraRole && (
                      <span className="block text-cap text-muted-foreground">{roleHint}</span>
                    )}
                    {extraRole && (
                      <span className="block text-cap text-muted-foreground">
                        {t(
                          'admin.createAdminDialog.roleAfterAccept',
                          'Give them {role} on Roles after they accept.',
                          { role: roleName(t, extraRole.key) }
                        )}
                      </span>
                    )}
                    {role === 'readonly' && (
                      <span className="block text-cap text-muted-foreground">
                        {t(
                          'admin.createAdminDialog.readOnlyNoSso',
                          'Read-only cannot set up SSO; that needs Platform owner.'
                        )}
                      </span>
                    )}
                  </dd>
                </dl>
                <p className="text-cap text-muted-foreground">
                  {t(
                    'admin.createAdminDialog.promoteConditions',
                    'They need 2FA on and must confirm by signing in. Every console sign-in of theirs alerts all administrators.'
                  )}
                </p>
                <div className="space-y-2">
                  <Label htmlFor="adm-promote-reason">
                    {t('admin.createAdminDialog.reason', 'Reason')}
                  </Label>
                  <Textarea
                    id="adm-promote-reason"
                    maxLength={1000}
                    rows={2}
                    value={reason}
                    onChange={(e) => {
                      setReason(e.target.value)
                      setReasonError(null)
                    }}
                    {...fieldErrorProps('adm-promote-reason', reasonError).control}
                  />
                  <FieldError {...fieldErrorProps('adm-promote-reason', reasonError).message} />
                </div>
              </div>
            </DialogBody>
            <DialogSubmitError message={error} />
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setOfferPromotion(false)
                  setError(null)
                }}
              >
                {t('admin.createAdminDialog.back', 'Back')}
              </Button>
              <Button type="submit" disabled={busy || cannotEmail}>
                {busy && <Loader2 className="me-2 size-4 animate-spin" />}
                {t('admin.createAdminDialog.promoteAction', 'Promote existing account')}
              </Button>
            </DialogFooter>
          </DialogForm>
        ) : created ? (
          <>
            <DialogHeader>
              <DialogTitle>
                {t('admin.createAdminDialog.administratorAdded', 'Administrator added')}
              </DialogTitle>
              <DialogDescription>
                {created.emailed
                  ? t(
                      'admin.createAdminDialog.invitationSent',
                      'An invitation was sent to this address. The link works once and expires in 24 hours. They choose their own password, then set up two-step verification when they open the console.'
                    )
                  : created.link
                    ? t(
                        'admin.createAdminDialog.invitationLinkShownOnce',
                        'This platform cannot send email. Give this link only to the new administrator. It is shown once, works once and expires in 24 hours.'
                      )
                    : t(
                        'admin.createAdminDialog.invitationNotSent',
                        'The administrator was added, but the invitation email could not be sent. They can use Forgot password on the sign-in page.'
                      )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-2 py-4 text-sm">
                <dt className="text-muted-foreground">
                  {t('admin.createAdminDialog.email', 'Email')}
                </dt>
                <dd className="min-w-0 break-words">
                  <BreakText>{created.email}</BreakText>
                </dd>
                {roleGift && (
                  <>
                    <dt className="text-muted-foreground">
                      {t('admin.createAdminDialog.role', 'Role')}
                    </dt>
                    <dd role="status">
                      {t(`admin.createAdminDialog.roleGift.${roleGift.result}`, undefined, {
                        role: roleName(t, roleGift.key),
                      })}
                    </dd>
                  </>
                )}
                {created.link && (
                  <>
                    <dt className="text-muted-foreground">
                      {t('admin.createAdminDialog.invitationLink', 'Invitation link')}
                    </dt>
                    <dd className="flex min-w-0 items-center gap-2">
                      <code className="min-w-0 flex-1 rounded bg-muted px-2 py-1.5 text-code [overflow-wrap:anywhere] select-all">
                        <BreakText>{created.link}</BreakText>
                      </code>
                      <Button
                        type="button"
                        size="icon"
                        variant="outline"
                        aria-label={t(
                          'admin.createAdminDialog.copyInvitationLink',
                          'Copy invitation link'
                        )}
                        onClick={async () => {
                          if (created.link && (await copyToClipboard(created.link))) {
                            setCopied(true)
                          }
                        }}
                      >
                        {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
                      </Button>
                    </dd>
                  </>
                )}
              </dl>
            </DialogBody>
            <DialogFooter>
              <Button onClick={close} disabled={roleGift?.result === 'giving'}>
                {t('admin.createAdminDialog.done', 'Done')}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <DialogForm onSubmit={submit}>
            <DialogHeader>
              <DialogTitle>
                {t('admin.createAdminDialog.newAdministrator', 'New administrator')}
              </DialogTitle>
              <DialogDescription>
                <MailText k="admin.createAdminDialog.anAdministratorSignsInOn" />
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <Label htmlFor="adm-name">{t('admin.createAdminDialog.name', 'Name')}</Label>
                  <Input
                    id="adm-name"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="adm-email">{t('admin.createAdminDialog.email', 'Email')}</Label>
                  <Input
                    id="adm-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                  <p className="text-cap text-muted-foreground">
                    {t(
                      'admin.createAdminDialog.emailHint',
                      'Use an address with no account yet, such as name+admin@company.com.'
                    )}
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="adm-role">{t('admin.createAdminDialog.role', 'Role')}</Label>
                  <Select
                    value={breakGlass ? 'super_admin' : role}
                    disabled={breakGlass}
                    onValueChange={setRole}
                  >
                    <SelectTrigger id="adm-role">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {ADMIN_ROLE_OPTIONS.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {roleName(t, o.value)}
                        </SelectItem>
                      ))}
                      {extraRoles.map((r) => (
                        <SelectItem key={r.key} value={r.key}>
                          {roleName(t, r.key)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">
                    {roleHint}
                    {extraRole && (
                      <>
                        {' '}
                        {t(
                          'admin.createAdminDialog.startsReadOnly',
                          'They also get Read-only, which every administrator has at least.'
                        )}
                      </>
                    )}
                  </p>
                </div>
                {extraRole && (
                  <div className="space-y-2">
                    <Label htmlFor="adm-role-reason">
                      {t('admin.createAdminDialog.reason', 'Reason')}
                    </Label>
                    <Textarea
                      id="adm-role-reason"
                      maxLength={1000}
                      rows={2}
                      value={reason}
                      onChange={(e) => {
                        setReason(e.target.value)
                        setReasonError(null)
                      }}
                      {...fieldErrorProps('adm-role-reason', reasonError).control}
                    />
                    <FieldError {...fieldErrorProps('adm-role-reason', reasonError).message} />
                  </div>
                )}
                <div className="flex items-start gap-3 rounded-md border p-3">
                  <Checkbox
                    id="adm-break-glass"
                    checked={breakGlass}
                    onCheckedChange={(v) => setBreakGlass(v === true)}
                  />
                  <div className="space-y-1">
                    <Label htmlFor="adm-break-glass">
                      {t(
                        'admin.createAdminDialog.breakGlassEmergencyAccessAccount',
                        'Emergency access account'
                      )}
                    </Label>
                    <p className="text-xs text-muted-foreground">
                      {t(
                        'admin.createAdminDialog.aLocalSuperAdminFor',
                        'A local platform owner for when the identity provider is down: never bound to it, allowed to use its password when the IdP is required, and every sign-in alerts all administrators. Keep its credentials offline and test it at least every 90 days.'
                      )}
                    </p>
                  </div>
                </div>
              </div>
            </DialogBody>
            <DialogSubmitError message={error} />

            <DialogFooter>
              <Button type="button" variant="outline" onClick={close}>
                {t('common.cancel', 'Cancel')}
              </Button>
              <Button type="submit" disabled={busy}>
                {busy && <Loader2 className="me-2 size-4 animate-spin" />}
                {t('admin.createAdminDialog.createAdministrator', 'Send invitation')}
              </Button>
            </DialogFooter>
          </DialogForm>
        )}
      </DialogContent>
    </Dialog>
  )
}
