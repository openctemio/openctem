'use client'

import { useState, type FormEvent } from 'react'
import { Loader2, UserPlus } from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
  DialogForm,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useRoles } from '@/features/access-control/api/use-roles'
import { SetupLinkResult } from '@/features/shared/components/one-time-setup-link'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { useTranslation } from '@/context/i18n-provider'

import { createTenantUser } from '../api/use-members'
import { MAX_ROLES_PER_USER, type CreatedTenantUser } from '../types/member.types'
import { RoleChecklist, defaultViewerRoleId } from './role-checklist'

interface AddUserDialogProps {
  tenantSlug: string | undefined
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Only the owner may make someone an administrator (settings decision B2). */
  canGrantAdmin?: boolean
  /** Called after the account is created (refresh the member list). */
  onCreated?: () => void
  /**
   * Offered for every refusal that means "invite this person": opens the
   * invite form with what was typed here (UX-355).
   */
  onInviteInstead?: (typed: { email: string; name: string }) => void
}

/**
 * The refusals of direct add that an invitation fixes, and the sentence for
 * each. The API marks them (a code, or a reason on the 409); any other
 * refusal (a domain the organization does not allow, a role the caller may
 * not grant) is not one.
 */
type InviteRefusal = 'needsVerifiedDomain' | 'outsideOrganization' | 'accountExists'

export function inviteRefusalOf(err: unknown): InviteRefusal | null {
  if (!(err instanceof ApiClientError)) return null
  if (err.code === 'DIRECT_ADD_NEEDS_VERIFIED_DOMAIN') return 'needsVerifiedDomain'
  if (err.code === 'EXTERNAL_NEEDS_INVITATION') return 'outsideOrganization'
  if (err.statusCode === 409 && err.details?.reason === 'account_exists') return 'accountExists'
  return null
}

type Translate = (key: string, fallback?: string) => string

function inviteRefusalText(t: Translate, refusal: InviteRefusal): string {
  switch (refusal) {
    case 'needsVerifiedDomain':
      return t(
        'org.addUser.needsVerifiedDomain',
        'You can add people directly only on a verified domain. Invite them instead.'
      )
    case 'outsideOrganization':
      return t(
        'org.addUser.outsideOrganization',
        'This address is outside your organization. People outside it join by accepting an invitation.'
      )
    case 'accountExists':
      return t(
        'org.addUser.accountExists',
        'This email already has an account. Invite them to join instead.'
      )
  }
}

/**
 * Create an account for someone directly (no self-registration). The API either
 * emails them a setup link or returns a one-time link that is shown here once.
 */
export function AddUserDialog({
  tenantSlug,
  open,
  onOpenChange,
  onCreated,
  onInviteInstead,
  canGrantAdmin = false,
}: AddUserDialogProps) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [roleIds, setRoleIds] = useState<string[]>([])
  // Least privilege: start from the viewer role once the roles load.
  const [seeded, setSeeded] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The refusal that has a better road: invite the person instead.
  const [needsInvite, setNeedsInvite] = useState(false)
  const inviteOffered = needsInvite && !!onInviteInstead
  // Held only in this component's state; dropped when the dialog closes.
  const [created, setCreated] = useState<CreatedTenantUser | null>(null)

  const { roles, isLoading: rolesLoading } = useRoles({ skip: !open })
  const viewerId = defaultViewerRoleId(roles)
  if (open && !seeded && viewerId) {
    setSeeded(true)
    setRoleIds([viewerId])
  }

  const close = () => {
    onOpenChange(false)
    setName('')
    setEmail('')
    setRoleIds([])
    setSeeded(false)
    setError(null)
    setNeedsInvite(false)
    setCreated(null)
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!tenantSlug) return
    if (roleIds.length === 0) {
      setError(t('org.addUser.needRole', 'Select at least one role.'))
      return
    }
    setBusy(true)
    setError(null)
    setNeedsInvite(false)
    try {
      const res = await createTenantUser(tenantSlug, {
        email: email.trim(),
        name: name.trim(),
        role_ids: roleIds,
      })
      setCreated(res)
      toast.success(
        t('org.addUser.created', 'Account created for {email}', {
          email: res.user?.email ?? email.trim(),
        })
      )
      onCreated?.()
    } catch (err) {
      // A refusal an invitation fixes (outside address, unverified domain,
      // existing account) is said in the console's words with Invite instead.
      // Anything else (a domain that is not allowed, a role you do not hold)
      // shows the server's message where the admin is looking.
      const refusal = inviteRefusalOf(err)
      if (refusal) {
        setNeedsInvite(true)
        setError(inviteRefusalText(t, refusal))
      } else {
        setError(getErrorMessage(err, t('org.addUser.createFailed', 'Could not create the user')))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent>
        {created ? (
          <>
            <DialogHeader>
              <DialogTitle>{t('org.addUser.addedTitle', 'User added')}</DialogTitle>
              <DialogDescription>
                {t('org.addUser.addedBody', '{who} can sign in after setting a password.', {
                  who: created.user?.name || created.user?.email || '',
                })}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <div className="py-2">
                <SetupLinkResult outcome={created} email={created.user?.email ?? email.trim()} />
              </div>
            </DialogBody>
            <DialogFooter>
              <Button onClick={close}>{t('org.addUser.done', 'Done')}</Button>
            </DialogFooter>
          </>
        ) : (
          <DialogForm onSubmit={submit}>
            <DialogHeader>
              <DialogTitle>{t('org.addUser.title', 'Add user')}</DialogTitle>
              <DialogDescription>
                {t(
                  'org.addUser.desc',
                  'Create an account for someone in your organization. They get a link to set their password.'
                )}
              </DialogDescription>
            </DialogHeader>

            <DialogBody>
              <div className="space-y-5 py-4">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="add-user-name">{t('org.addUser.name', 'Name')}</Label>
                    <Input
                      id="add-user-name"
                      required
                      maxLength={255}
                      autoComplete="off"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="add-user-email">{t('org.addUser.email', 'Email')}</Label>
                    <Input
                      id="add-user-email"
                      type="email"
                      required
                      autoComplete="off"
                      placeholder={t('org.addUser.emailPlaceholder', 'colleague@company.com')}
                      value={email}
                      onChange={(e) => {
                        setEmail(e.target.value)
                        // The refusal was about the address typed then: a
                        // new address makes Add user the way forward again.
                        if (needsInvite) {
                          setNeedsInvite(false)
                          setError(null)
                        }
                      }}
                    />
                  </div>
                </div>

                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <div>
                      <Label>{t('org.addUser.assignRoles', 'Assign roles')}</Label>
                      <p className="text-xs text-muted-foreground">
                        {t(
                          'org.addUser.rolesHint',
                          'Roles define what this user can do (up to {max}).',
                          { max: MAX_ROLES_PER_USER }
                        )}
                      </p>
                    </div>
                    {roleIds.length > 0 && (
                      <Badge variant="secondary" className="text-xs">
                        {t('org.addUser.selected', '{count} selected', { count: roleIds.length })}
                      </Badge>
                    )}
                  </div>
                  <RoleChecklist
                    canGrantAdmin={canGrantAdmin}
                    roles={roles}
                    selected={roleIds}
                    onChange={setRoleIds}
                    loading={rolesLoading}
                    disabled={busy}
                    max={MAX_ROLES_PER_USER}
                  />
                </div>
              </div>
            </DialogBody>

            <DialogSubmitError message={error} />

            <DialogFooter>
              <Button type="button" variant="ghost" onClick={close}>
                {t('common.cancel', 'Cancel')}
              </Button>
              {/* After a refusal an invitation fixes, Invite instead is the
                  way forward: it becomes the primary button (last, so it is
                  on top on a phone) and Add user the secondary one. */}
              <Button
                type="submit"
                variant={inviteOffered ? 'outline' : 'default'}
                disabled={busy || !tenantSlug}
              >
                {busy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <UserPlus className="h-4 w-4" />
                )}
                {t('org.addUser.title', 'Add user')}
              </Button>
              {inviteOffered && (
                <Button
                  type="button"
                  onClick={() => {
                    // Read what was typed before close() clears the form.
                    const typed = { email: email.trim(), name: name.trim() }
                    close()
                    onInviteInstead?.(typed)
                  }}
                >
                  {t('org.addUser.inviteInstead', 'Invite instead')}
                </Button>
              )}
            </DialogFooter>
          </DialogForm>
        )}
      </DialogContent>
    </Dialog>
  )
}
