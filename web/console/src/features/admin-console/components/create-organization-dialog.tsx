'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState, type FormEvent } from 'react'
import { Loader2, Plus } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { SetupLinkResult } from '@/features/shared/components/one-time-setup-link'
import { createOrganization } from '../api/use-admin-organizations'
import { useUrlFilter } from '@/hooks/use-url-param'
import { FormDialog } from '@/features/shared/components/forms'
import { RoleRequiredNotice } from './role-required-notice'
import { AdminApiError } from '@console/lib/admin-api/client'
import type { AdminOrganization, CreatedOrganization } from '../types'
import { OwnerInvitationSentNotice } from './owner-invitation'

/** "Acme Corp" -> "acme-corp" (the API requires lowercase letters, digits, hyphens). */
function slugify(name: string): string {
  return name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100)
}

/**
 * What ?new=1 shows while the session may not create organizations: what it
 * needs, with the elevation when the administrator's role reaches it.
 */
export function CreateOrganizationBlocked() {
  const { t } = useTranslation()
  const [requested, setRequested] = useUrlFilter('new', '')
  return (
    <FormDialog
      open={requested === '1'}
      onOpenChange={(open) => {
        if (!open) setRequested('')
      }}
      title={t('admin.createOrganizationDialog.newOrganization', 'New organization')}
      submitLabel={t('admin.createOrganizationDialog.createOrganization', 'Create organization')}
      canSubmit={false}
      onSubmit={() => undefined}
    >
      <RoleRequiredNotice permission="platform.tenants.create" />
    </FormDialog>
  )
}

export function CreateOrganizationDialog({
  onCreated,
}: {
  onCreated: (org: AdminOrganization) => void
}) {
  const { t } = useTranslation()

  const [opened, setOpen] = useState(false)
  // ?new=1 (the console search's "Create organization") opens the form.
  const [requested, setRequested] = useUrlFilter('new', '')
  const open = opened || requested === '1'
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugEdited, setSlugEdited] = useState(false)
  const [owner, setOwner] = useState('')
  const [ownerName, setOwnerName] = useState('')
  const [description, setDescription] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Set when the owner's account was just created and the API returned a
  // one-time setup link: shown once, then the dialog moves on to the new org.
  const [created, setCreated] = useState<CreatedOrganization | null>(null)

  const [askDiscard, setAskDiscard] = useState(false)
  const typed = [name, slug, owner, ownerName, description].some((v) => v.trim() !== '')

  const reset = () => {
    setName('')
    setSlug('')
    setSlugEdited(false)
    setOwner('')
    setOwnerName('')
    setDescription('')
    setError(null)
    setCreated(null)
  }

  const finish = (org: AdminOrganization) => {
    setOpen(false)
    setRequested('')
    reset()
    onCreated(org)
  }

  const close = () => {
    setAskDiscard(false)
    setOpen(false)
    setRequested('')
    reset()
  }

  // Escape, the X, a click outside and Cancel all ask before they drop what
  // was typed. While the request runs nothing closes: its answer may carry the
  // owner's one-time link.
  const requestClose = () => {
    if (busy) return
    if (created) finish(created)
    else if (typed) setAskDiscard(true)
    else close()
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const org = await createOrganization({
        name: name.trim(),
        slug: slug.trim(),
        owner_email: owner.trim(),
        owner_name: ownerName.trim() || undefined,
        description: description.trim() || undefined,
      })
      toast.success(
        t('admin.createOrganizationDialog.created', '{name} created', { name: org.name })
      )
      if (org.owner_invited) {
        // An existing account: the organization waits for them to accept.
        setCreated(org)
        return
      }
      if (org.owner_setup?.setup_token || org.owner_setup?.email_failed) {
        // No email could be sent: show the owner's one-time link before
        // leaving. A failed send (SMTP configured) returns no link; say so.
        setCreated(org)
        return
      }
      if (org.owner_setup?.email_sent) {
        toast.success(
          t(
            'admin.createOrganizationDialog.emailedSetPasswordLink',
            '{owner} was emailed a link to set their password',
            { owner: owner.trim() }
          )
        )
      }
      finish(org)
    } catch (err) {
      setError(
        err instanceof AdminApiError
          ? err.message
          : t('admin.createOrganizationDialog.createFailed', 'Could not create the organization')
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Dialog open={open} onOpenChange={(next) => (next ? setOpen(true) : requestClose())}>
        <DialogTrigger asChild>
          <Button size="sm">
            <Plus className="me-2 size-4" />
            {t('admin.createOrganizationDialog.newOrganization', 'New organization')}
          </Button>
        </DialogTrigger>
        <DialogContent size="sm">
          {created?.owner_invited ? (
            <>
              <DialogHeader>
                <DialogTitle>
                  {t('admin.createOrganizationDialog.created', '{name} created', {
                    name: created.name,
                  })}
                </DialogTitle>
              </DialogHeader>
              <DialogBody>
                <div className="py-2">
                  <OwnerInvitationSentNotice
                    email={owner.trim()}
                    invitation={created.owner_invitation}
                    emailDelivery={created.email_delivery}
                  />
                </div>
              </DialogBody>
              <DialogFooter>
                <Button onClick={() => finish(created)}>
                  {t('admin.createOrganizationDialog.done', 'Done')}
                </Button>
              </DialogFooter>
            </>
          ) : created?.owner_setup ? (
            <>
              <DialogHeader>
                <DialogTitle>
                  {t('admin.createOrganizationDialog.created', '{name} created', {
                    name: created.name,
                  })}
                </DialogTitle>
                <DialogDescription>
                  {t(
                    'admin.createOrganizationDialog.accountCreatedForOwner',
                    'An account was created for the owner, {owner}. They sign in after setting a password.',
                    { owner: owner.trim() }
                  )}
                </DialogDescription>
              </DialogHeader>
              <DialogBody>
                <div className="py-2">
                  <SetupLinkResult outcome={created.owner_setup} email={owner.trim()} />
                </div>
              </DialogBody>
              <DialogFooter>
                <Button onClick={() => finish(created)}>
                  {t('admin.createOrganizationDialog.done', 'Done')}
                </Button>
              </DialogFooter>
            </>
          ) : (
            <DialogForm onSubmit={submit}>
              <DialogHeader>
                <DialogTitle>
                  {t('admin.createOrganizationDialog.newOrganization', 'New organization')}
                </DialogTitle>
                <DialogDescription>
                  {t(
                    'admin.createOrganizationDialog.ownerAccountOrInvitation',
                    'If the owner has no account yet, one is created and they get a link to set their password. Someone who already has an account gets an invitation and becomes the owner when they accept.'
                  )}
                </DialogDescription>
              </DialogHeader>
              <DialogBody>
                <div className="space-y-4 py-4">
                  <div className="space-y-2">
                    <Label htmlFor="org-name">
                      {t('admin.createOrganizationDialog.name', 'Name')}
                    </Label>
                    <Input
                      id="org-name"
                      required
                      minLength={2}
                      maxLength={100}
                      value={name}
                      onChange={(e) => {
                        setName(e.target.value)
                        if (!slugEdited) setSlug(slugify(e.target.value))
                      }}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="org-slug">
                      {t('admin.createOrganizationDialog.slug', 'Short name')}
                    </Label>
                    <Input
                      id="org-slug"
                      required
                      minLength={3}
                      maxLength={100}
                      pattern="[a-z0-9]+(-[a-z0-9]+)*"
                      title={t(
                        'admin.createOrganizationDialog.lowercaseLettersDigitsAndHyphens',
                        'Lowercase letters, digits and hyphens'
                      )}
                      value={slug}
                      onChange={(e) => {
                        setSlugEdited(true)
                        setSlug(e.target.value.toLowerCase())
                      }}
                    />
                    <p className="text-cap text-muted-foreground">
                      {t(
                        'admin.createOrganizationDialog.usedInUrlsIncludingThe',
                        'Used in URLs, including the SAML sign-in addresses.'
                      )}
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="org-owner">
                      {t('admin.createOrganizationDialog.ownerEmail', 'Owner email')}
                    </Label>
                    <Input
                      id="org-owner"
                      type="email"
                      required
                      value={owner}
                      onChange={(e) => setOwner(e.target.value)}
                    />
                    <p className="text-cap text-muted-foreground">
                      {t(
                        'admin.createOrganizationDialog.existingInvitedOrNew',
                        'An existing account (they are invited to accept), or a new person (an account is created for them).'
                      )}
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="org-owner-name">
                      {t(
                        'admin.createOrganizationDialog.ownerNameOptional',
                        'Owner name (optional)'
                      )}
                    </Label>
                    <Input
                      id="org-owner-name"
                      maxLength={255}
                      value={ownerName}
                      onChange={(e) => setOwnerName(e.target.value)}
                    />
                    <p className="text-cap text-muted-foreground">
                      {t(
                        'admin.createOrganizationDialog.usedOnlyWhenANew',
                        'Used only when a new account is created for the owner.'
                      )}
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="org-description">
                      {t(
                        'admin.createOrganizationDialog.descriptionOptional',
                        'Description (optional)'
                      )}
                    </Label>
                    <Textarea
                      id="org-description"
                      maxLength={500}
                      value={description}
                      onChange={(e) => setDescription(e.target.value)}
                    />
                  </div>
                  {error && <p className="text-body text-destructive">{error}</p>}
                </div>
              </DialogBody>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={requestClose} disabled={busy}>
                  {t('common.cancel', 'Cancel')}
                </Button>
                <Button type="submit" disabled={busy}>
                  {busy && <Loader2 className="me-2 size-4 animate-spin" />}
                  {t('admin.createOrganizationDialog.createOrganization', 'Create organization')}
                </Button>
              </DialogFooter>
            </DialogForm>
          )}
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={askDiscard}
        onOpenChange={setAskDiscard}
        title={t('confirm.discardTitle', 'Discard your changes?')}
        desc={t(
          'confirm.discardCloseDesc',
          'You have changes that are not saved. Closing now discards them.'
        )}
        cancelBtnText={t('confirm.keepEditing', 'Keep editing')}
        confirmText={t('confirm.discard', 'Discard')}
        destructive
        handleConfirm={close}
      />
    </>
  )
}
