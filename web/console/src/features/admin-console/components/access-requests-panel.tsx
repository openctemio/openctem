'use client'

import { useState, type FormEvent } from 'react'
import { Check, Inbox, Loader2, X } from 'lucide-react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { EmptyState, ErrorState, RelativeTime, PageStack } from '@/features/shared'
import { SetupLinkResult } from '@/features/shared/components/one-time-setup-link'
import type { AccessRequest, ApproveAccessRequestResult } from '@/lib/api/generated'
import { AdminApiError } from '@console/lib/admin-api/client'
import {
  approveAccessRequest,
  rejectAccessRequest,
  useAccessRequests,
  type AccessRequestStatusFilter,
} from '../api/use-access-requests'
import { useTranslation } from '@/context/i18n-provider'

/** "Acme Corp" -> "acme-corp" (lowercase letters, digits, hyphens). */
export function slugFromCompany(name: string): string {
  return name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 50)
}

const STATUS_KEY: Record<string, string> = {
  pending: 'admin.accessRequestsPanel.status.pending',
  unconfirmed: 'admin.accessRequestsPanel.status.unconfirmed',
  approved: 'admin.accessRequestsPanel.status.approved',
  rejected: 'admin.accessRequestsPanel.status.rejected',
}

function ApproveDialog({
  request,
  onClose,
  onDone,
}: {
  request: AccessRequest | null
  onClose: () => void
  onDone: () => void
}) {
  const { t } = useTranslation()

  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ApproveAccessRequestResult | null>(null)
  const [forId, setForId] = useState<string | null>(null)

  if (request && forId !== request.id) {
    setForId(request.id ?? null)
    setName(request.company ?? '')
    setSlug(slugFromCompany(request.company ?? ''))
    setError(null)
    setResult(null)
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!request?.id) return
    setBusy(true)
    setError(null)
    try {
      const res = await approveAccessRequest(request.id, { name: name.trim(), slug: slug.trim() })
      toast.success(
        t('admin.accessRequestsPanel.organizationCreatedFor', 'Organization created for {email}', {
          email: request.email ?? '',
        })
      )
      // A link to hand over, or an email that failed: the administrator must
      // know before the dialog closes, the owner cannot sign in otherwise.
      if (res.owner_setup?.setup_token || res.owner_setup?.email_failed) {
        setResult(res)
      } else {
        onDone()
      }
    } catch (err) {
      setError(
        err instanceof AdminApiError
          ? err.message
          : t('admin.accessRequestsPanel.approveFailed', 'Could not approve the request')
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={!!request} onOpenChange={(o) => !o && !busy && (result ? onDone() : onClose())}>
      <DialogContent>
        {result?.owner_setup ? (
          <>
            <DialogHeader>
              <DialogTitle>
                {t('admin.accessRequestsPanel.organizationCreated', 'Organization created')}
              </DialogTitle>
              <DialogDescription>
                {result.owner_setup.setup_token
                  ? t(
                      'admin.accessRequestsPanel.emailCouldNotBeSent',
                      'Email could not be sent. Give the owner this one-time link.'
                    )
                  : t(
                      'admin.createOrganizationDialog.accountCreatedForOwner',
                      'An account was created for the owner, {owner}. They sign in after setting a password.',
                      { owner: request?.email ?? '' }
                    )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <SetupLinkResult
                outcome={{ ...result.owner_setup, email_sent: !!result.owner_setup.email_sent }}
                email={request?.email ?? ''}
              />
            </DialogBody>
            <DialogFooter>
              <Button onClick={onDone}>{t('admin.accessRequestsPanel.done', 'Done')}</Button>
            </DialogFooter>
          </>
        ) : (
          <DialogForm onSubmit={submit}>
            <DialogHeader>
              <DialogTitle>
                {t('admin.accessRequestsPanel.approveAccessRequest', 'Approve access request')}
              </DialogTitle>
              <DialogDescription>
                {t(
                  'admin.accessRequestsPanel.createsTheOrganizationWithAs',
                  'Creates the organization with {email} as its owner. A new account gets a one-time set-password link by email.',
                  { email: request?.email ?? '' }
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="ar-name">
                  {t('admin.accessRequestsPanel.organizationName', 'Organization name')}
                </Label>
                <Input
                  id="ar-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={100}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="ar-slug">{t('admin.accessRequestsPanel.slug', 'Short name')}</Label>
                <Input
                  id="ar-slug"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value.toLowerCase())}
                  pattern="[a-z0-9]+(-[a-z0-9]+)*"
                  minLength={3}
                  maxLength={50}
                  required
                />
              </div>
              {error && (
                <p role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
                {t('common.cancel', 'Cancel')}
              </Button>
              <Button type="submit" disabled={busy || !name.trim() || slug.trim().length < 3}>
                {busy && <Loader2 className="me-1.5 size-4 animate-spin" />}
                {t('admin.accessRequestsPanel.createOrganization', 'Create organization')}
              </Button>
            </DialogFooter>
          </DialogForm>
        )}
      </DialogContent>
    </Dialog>
  )
}

/**
 * Organizations > Access requests: people who asked for an organization while
 * sign-up is closed. Any administrator sees the queue; ops admins and super
 * admins approve or reject.
 */
export function AccessRequestsPanel({ canDecide }: { canDecide: boolean }) {
  const { t } = useTranslation()
  const [status, setStatus] = useState<AccessRequestStatusFilter>('')
  const { data, error, isLoading, mutate } = useAccessRequests(status)
  const [approving, setApproving] = useState<AccessRequest | null>(null)
  const [rejecting, setRejecting] = useState<AccessRequest | null>(null)
  const [busy, setBusy] = useState(false)

  const reject = async () => {
    if (!rejecting?.id) return
    setBusy(true)
    try {
      await rejectAccessRequest(rejecting.id)
      toast.success(t('admin.accessRequestsPanel.requestRejected', 'Request rejected'))
      setRejecting(null)
      void mutate()
    } catch (err) {
      toast.error(
        err instanceof AdminApiError
          ? err.message
          : t('admin.accessRequestsPanel.couldNotRejectTheRequest', 'Could not reject the request')
      )
    } finally {
      setBusy(false)
    }
  }

  const rows = data?.data ?? []

  return (
    <PageStack>
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          {data
            ? t('admin.accessRequestsPanel.countStatus', '{count} {status}', {
                count: data.total ?? 0,
                status: status
                  ? t(STATUS_KEY[status]).toLowerCase()
                  : t('admin.accessRequestsPanel.status.open', 'open'),
              })
            : ''}
        </p>
        <Select
          value={status || 'open'}
          onValueChange={(v) => setStatus(v === 'open' ? '' : (v as AccessRequestStatusFilter))}
        >
          <SelectTrigger aria-label={t('admin.accessRequestsPanel.status', 'Status')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="open">{t('admin.accessRequestsPanel.open', 'Open')}</SelectItem>
            <SelectItem value="pending">
              {t('admin.accessRequestsPanel.pending', 'Pending')}
            </SelectItem>
            <SelectItem value="unconfirmed">
              {t('admin.accessRequestsPanel.emailNotConfirmed', 'Email not confirmed')}
            </SelectItem>
            <SelectItem value="approved">
              {t('admin.accessRequestsPanel.approved', 'Approved')}
            </SelectItem>
            <SelectItem value="rejected">
              {t('admin.accessRequestsPanel.rejected', 'Rejected')}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>

      {error ? (
        <ErrorState
          title={t('admin.accessRequestsPanel.accessRequests', 'access requests')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : isLoading ? (
        <Skeleton className="h-40 w-full" />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={Inbox}
          title={t('admin.accessRequestsPanel.noRequests', 'No requests')}
          description={t(
            'admin.accessRequestsPanel.requestsAppearHereWhenSign',
            'Requests appear here when sign-up is closed and request access is on (Settings > Sign-up).'
          )}
        />
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('admin.accessRequestsPanel.received', 'Received')}</TableHead>
                <TableHead>{t('admin.accessRequestsPanel.company', 'Company')}</TableHead>
                <TableHead>{t('admin.accessRequestsPanel.requester', 'Requester')}</TableHead>
                <TableHead>{t('admin.accessRequestsPanel.note', 'Note')}</TableHead>
                <TableHead>{t('admin.accessRequestsPanel.status', 'Status')}</TableHead>
                {canDecide && (
                  <TableHead className="text-end">
                    {t('admin.accessRequestsPanel.decision', 'Decision')}
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>
                    <RelativeTime date={r.created_at} />
                  </TableCell>
                  <TableCell className="font-medium">{r.company}</TableCell>
                  <TableCell>{r.email}</TableCell>
                  <TableCell className="max-w-xs truncate text-sm text-muted-foreground">
                    {r.note}
                  </TableCell>
                  <TableCell>
                    <Badge variant={r.status === 'pending' ? 'default' : 'outline'}>
                      {STATUS_KEY[r.status ?? ''] ? t(STATUS_KEY[r.status ?? '']) : r.status}
                    </Badge>
                  </TableCell>
                  {canDecide && (
                    <TableCell className="text-end">
                      {(r.status === 'pending' || r.status === 'unconfirmed') && (
                        <div className="flex justify-end gap-2">
                          <Button
                            size="sm"
                            disabled={r.status !== 'pending'}
                            title={
                              r.status !== 'pending'
                                ? t(
                                    'admin.accessRequestsPanel.theRequesterHasNotConfirmed',
                                    'The requester has not confirmed the email yet'
                                  )
                                : undefined
                            }
                            onClick={() => setApproving(r)}
                          >
                            <Check className="me-1 size-4" />
                            {t('admin.accessRequestsPanel.approve', 'Approve')}
                          </Button>
                          <Button size="sm" variant="outline" onClick={() => setRejecting(r)}>
                            <X className="me-1 size-4" />
                            {t('admin.accessRequestsPanel.reject', 'Reject')}
                          </Button>
                        </div>
                      )}
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <ApproveDialog
        request={approving}
        onClose={() => setApproving(null)}
        onDone={() => {
          setApproving(null)
          void mutate()
        }}
      />
      <ConfirmDialog
        open={!!rejecting}
        onOpenChange={(o) => !o && !busy && setRejecting(null)}
        title={t('confirm.accessRequest.rejectTitle', 'Reject the request from {email}?', {
          email: rejecting?.email ?? '',
        })}
        desc={
          rejecting?.confirmed
            ? t(
                'confirm.accessRequest.rejectDesc',
                'They get a short email saying the request was not approved.'
              )
            : t(
                'confirm.accessRequest.rejectUnconfirmedDesc',
                'The requester never confirmed the email, so no email is sent.'
              )
        }
        destructive
        isLoading={busy}
        handleConfirm={() => void reject()}
        confirmText={t('confirm.reject', 'Reject')}
      />
    </PageStack>
  )
}
