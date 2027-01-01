'use client'

/** Mark a task fixed, split findings off it, cancel it. */

import { useEffect, useState } from 'react'
import Link from '@/components/link'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import type { MarkFixedResult, RemediationTask } from '../api/types'
import { endOfLocalDay, localDay } from '@/lib/date-only'
import { usePickerOwners } from '../api/use-picker-owners'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import {
  requestOwnerAccess,
  type OwnerCandidate,
} from '../api/use-owner-access'
import { fixRefusalText } from '@/features/findings/lib/bulk-result'
import { ConfirmNewOption } from './confirm-new'
import { OwnerCombobox, gapOf, type OwnerValue } from './owner-combobox'

/**
 * What Mark fixed did, in plain counts (only the ones that happened), and the
 * next step for each claimed finding: an automatic re-check, or a reviewer
 * under Awaiting verification for a finding nothing re-checks (a manual one).
 */
function MarkFixedOutcome({ result }: { result: MarkFixedResult }) {
  const { t } = useTranslation()
  const queued = Math.min(result.validations_queued, result.updated)
  const waiting = result.waiting_confirmation ?? 0
  const confirmers = (result.confirmers ?? []).join(', ')
  const held = Math.min(result.validations_waiting ?? 0, result.updated - queued)
  const manual = Math.max(0, result.updated - queued - held)
  return (
    <>
      <p className="font-medium">
        {t(
          'remediationHub.markFixed.claimed',
          '{count, plural, one {# finding claimed fixed.} other {# findings claimed fixed.}}',
          { count: result.updated }
        )}
      </p>
      {(result.skipped > 0 || result.failed > 0) && (
        <p className="text-muted-foreground">
          {[
            result.skipped > 0
              ? t(
                  'remediationHub.markFixed.alreadyClaimed',
                  '{count, plural, one {# was already claimed.} other {# were already claimed.}}',
                  { count: result.skipped }
                )
              : null,
            result.failed > 0
              ? t(
                  'remediationHub.markFixed.refused',
                  '{count, plural, one {# was refused (reason below).} other {# were refused (reasons below).}}',
                  { count: result.failed }
                )
              : null,
          ]
            .filter(Boolean)
            .join(' ')}
        </p>
      )}
      {waiting > 0 && (
        <p>
          {confirmers
            ? t('remediationHub.markFixed.waitingNamed', undefined, {
                count: waiting,
                names: confirmers,
              })
            : t('remediationHub.markFixed.waiting', undefined, { count: waiting })}
        </p>
      )}
      {queued > 0 && (
        <p>
          {t(
            'remediationHub.markFixed.nextRecheck',
            '{count, plural, one {A re-check is queued: the finding closes when it passes.} other {# re-checks are queued: each finding closes when its own check passes.}}',
            { count: queued }
          )}
        </p>
      )}
      {held > 0 && (
        <p className="text-sm">
          {t(
            'remediationHub.markFixed.nextWaiting',
            '{count, plural, one {A re-check waits and runs by itself.} other {# re-checks wait and run by themselves.}}',
            { count: held }
          )}
        </p>
      )}
      {manual > 0 && (
        <p>
          {t(
            'remediationHub.markFixed.nextReview',
            '{count, plural, one {Nothing re-checks this finding automatically: it waits under Awaiting verification in Findings until a person who may verify it does.} other {Nothing re-checks # of these findings automatically: they wait under Awaiting verification in Findings until a person who may verify them does.}}',
            { count: manual }
          )}{' '}
          <Link href="/findings?view=verify" className="font-medium underline">
            {t('remediationHub.markFixed.openAwaitingVerification', 'Open Awaiting verification')}
          </Link>
        </p>
      )}
    </>
  )
}

/** One line per reason, with how many findings it stopped. */
function RefusedRows({ rows }: { rows: MarkFixedResult['rows'] }) {
  const { t } = useTranslation()
  const counts = new Map<string, number>()
  for (const r of rows) {
    if (r.outcome !== 'failed') continue
    const code = r.code ?? 'not_allowed'
    counts.set(code, (counts.get(code) ?? 0) + 1)
  }
  if (counts.size === 0) return null
  return (
    <ul className="text-muted-foreground list-disc space-y-1 ps-5 text-xs">
      {[...counts].map(([code, count]) => (
        <li key={code}>
          {t('remediationHub.markFixed.refusedLine', undefined, {
            count,
            reason: fixRefusalText(t, code),
          })}
        </li>
      ))}
    </ul>
  )
}

export function MarkFixedDialog({
  task,
  open,
  onOpenChange,
  onConfirm,
  busy,
  result,
}: {
  task: RemediationTask
  open: boolean
  onOpenChange: (o: boolean) => void
  onConfirm: (note: string) => void
  busy?: boolean
  result?: MarkFixedResult | null
}) {
  const { t } = useTranslation()
  const [note, setNote] = useState('')
  useEffect(() => {
    if (open) setNote('')
  }, [open])
  const openCount = task.counts.open + task.counts.in_progress
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('remediationHub.markFixed.title')}</DialogTitle>
          <DialogDescription>
            {result
              ? t(
                  'remediationHub.markFixed.doneDescription',
                  'What was done, and what happens next.'
                )
              : t('remediationHub.markFixed.description', undefined, { n: openCount })}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {result ? (
            <div className="space-y-2 text-sm" data-testid="mark-fixed-result">
              <MarkFixedOutcome result={result} />
              <RefusedRows rows={result.rows} />
            </div>
          ) : (
            <>
              <Label htmlFor="mark-fixed-note">{t('remediationHub.markFixed.note')}</Label>
              <Textarea
                id="mark-fixed-note"
                value={note}
                maxLength={2000}
                placeholder={t('remediationHub.markFixed.notePlaceholder')}
                onChange={(e) => setNote(e.target.value)}
              />
              <p className="text-muted-foreground text-xs">{t('remediationHub.markFixed.hint')}</p>
            </>
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {result ? t('remediationHub.actions.close') : t('remediationHub.actions.cancel')}
          </Button>
          {!result && (
            <Button onClick={() => onConfirm(note.trim())} disabled={busy || !note.trim()}>
              {t('remediationHub.markFixed.confirm')}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function SplitDialog({
  task,
  count,
  findingIds,
  open,
  onOpenChange,
  onConfirm,
  busy,
}: {
  task: RemediationTask
  count: number
  /** The findings being split off: what a new owner has to be able to see. */
  findingIds?: string[]
  open: boolean
  onOpenChange: (o: boolean) => void
  onConfirm: (body: {
    title: string
    assignee_user_id?: string
    assignee_group_id?: string
    confirm_owner_access?: boolean
    confirm_new?: boolean
  }) => void
  busy?: boolean
}) {
  const { t } = useTranslation()
  const owners = usePickerOwners({ findingIds }, open, {
    userId: task.assignee_user_id,
    userName: task.assignee_name,
    groupId: task.assignee_group_id,
    groupName: task.assignee_group_name,
  })
  const [title, setTitle] = useState('')
  const [owner, setOwner] = useState<OwnerValue | null>(null)
  const [consent, setConsent] = useState(false)
  const [confirmNew, setConfirmNew] = useState(false)
  const { hasPermission } = usePermissions()
  const canAssign = hasPermission(Permission.FindingsAssign)
  const { access } = owners
  useEffect(() => {
    if (open) {
      setTitle(task.title)
      setOwner(null)
      setConsent(false)
      setConfirmNew(false)
    }
  }, [open, task.title])
  // A new owner who cannot see the findings needs the assigner's consent.
  const gap = owner ? gapOf(access, owner) : undefined
  // The new task is somebody's work when they are picked here or kept from this one.
  const given = !!(
    owner?.userId ||
    owner?.groupId ||
    task.assignee_user_id ||
    task.assignee_group_id
  )
  const needsConsent = !!gap && (!canAssign || !consent)
  const requestAccess = async (c: OwnerCandidate) => {
    if (!findingIds?.[0]) return
    try {
      await requestOwnerAccess(
        findingIds[0],
        t('remediationHub.ownerAccess.requestComment', undefined, {
          name: c.name,
          findings: c.missing_findings,
          assets: c.missing_assets,
        })
      )
      toast.success(t('remediationHub.ownerAccess.requested'))
    } catch {
      toast.error(t('remediationHub.ownerAccess.requestFailed'))
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('remediationHub.split.title', undefined, { n: count })}</DialogTitle>
          <DialogDescription>{t('remediationHub.split.description')}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          <div className="space-y-1">
            <Label htmlFor="split-title">{t('remediationHub.accept.taskTitle')}</Label>
            <Input
              id="split-title"
              value={title}
              maxLength={300}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="split-owner">{t('remediationHub.split.owner')}</Label>
            <OwnerCombobox
              id="split-owner"
              label={t('remediationHub.split.owner')}
              value={owner ?? { userId: task.assignee_user_id, groupId: task.assignee_group_id }}
              suggested={{ userId: task.assignee_user_id, groupId: task.assignee_group_id }}
              suggestedLabel={t('remediationHub.split.current')}
              onChange={setOwner}
              users={owners.users}
              groups={owners.groups}
              usersState={owners.usersState}
              groupsState={owners.groupsState}
              access={access}
              search={owners.search}
              canAssign={canAssign}
              consent={consent}
              onConsentChange={setConsent}
              onRequestAccess={requestAccess}
            />
            <p className="text-muted-foreground text-xs">{t('remediationHub.split.keepOwner')}</p>
          </div>
          {given && (
            <ConfirmNewOption
              id="split-confirm-new"
              checked={confirmNew}
              onCheckedChange={setConfirmNew}
              t={t}
            />
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('remediationHub.actions.cancel')}
          </Button>
          <Button
            disabled={busy || !title.trim() || needsConsent}
            onClick={() =>
              onConfirm({
                title: title.trim(),
                ...(owner?.userId ? { assignee_user_id: owner.userId } : {}),
                ...(owner?.groupId ? { assignee_group_id: owner.groupId } : {}),
                ...(gap && consent ? { confirm_owner_access: true } : {}),
                ...(given && confirmNew ? { confirm_new: true } : {}),
              })
            }
          >
            {t('remediationHub.split.confirm')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** What the edit dialog sends: only what changed (a null clears). */
export interface EditTaskChanges {
  title?: string
  description?: string
  assignee_user_id?: string | null
  assignee_group_id?: string | null
  deadline?: string | null
  confirm_owner_access?: boolean
  confirm_new?: boolean
}

/**
 * Correct a task: its title, description, owner (a person or a team) and deadline. The
 * owner rules are the server's: a new owner who cannot see the task's
 * findings needs the consent of an assigner.
 */
export function EditTaskDialog({
  task,
  open,
  onOpenChange,
  onSave,
  busy,
}: {
  task: RemediationTask
  open: boolean
  onOpenChange: (o: boolean) => void
  onSave: (changes: EditTaskChanges) => void
  busy?: boolean
}) {
  const { t } = useTranslation()
  const owners = usePickerOwners({ taskId: task.id }, open, {
    userId: task.assignee_user_id,
    userName: task.assignee_name,
    groupId: task.assignee_group_id,
    groupName: task.assignee_group_name,
  })
  const { hasPermission } = usePermissions()
  const canAssign = hasPermission(Permission.FindingsAssign)
  const { access } = owners
  // The day the reader sees on the task, not the day it is in UTC.
  const startDate = localDay(task.deadline)
  const [title, setTitle] = useState(task.title)
  const [description, setDescription] = useState(task.description ?? '')
  const [owner, setOwner] = useState<OwnerValue | null>(null)
  const [date, setDate] = useState(startDate)
  const [consent, setConsent] = useState(false)
  const [confirmNew, setConfirmNew] = useState(false)
  useEffect(() => {
    if (open) {
      setTitle(task.title)
      setDescription(task.description ?? '')
      setOwner(null)
      setDate(localDay(task.deadline))
      setConsent(false)
      setConfirmNew(false)
    }
  }, [open, task.title, task.description, task.deadline])
  const current: OwnerValue = { userId: task.assignee_user_id, groupId: task.assignee_group_id }
  const ownerChanged =
    !!owner && (owner.userId !== current.userId || owner.groupId !== current.groupId)
  const gap = ownerChanged && owner ? gapOf(access, owner) : undefined
  const needsConsent = !!gap && (!canAssign || !consent)
  const given = ownerChanged && !!(owner?.userId || owner?.groupId)
  const changes: EditTaskChanges = {}
  if (title.trim() && title.trim() !== task.title) changes.title = title.trim()
  if (description.trim() !== (task.description ?? '').trim())
    changes.description = description.trim()
  if (ownerChanged && owner) {
    changes.assignee_user_id = owner.userId ?? null
    changes.assignee_group_id = owner.groupId ?? null
    if (gap && consent) changes.confirm_owner_access = true
    if (given && confirmNew) changes.confirm_new = true
  }
  if (date !== startDate) changes.deadline = date ? endOfLocalDay(date) : null
  const dirty = Object.keys(changes).length > 0
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('remediationHub.edit.title')}</DialogTitle>
          <DialogDescription>{t('remediationHub.edit.description')}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          <div className="space-y-1">
            <Label htmlFor="edit-task-title">{t('remediationHub.accept.taskTitle')}</Label>
            <Input
              id="edit-task-title"
              value={title}
              maxLength={300}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="edit-task-description">
              {t('remediationHub.edit.descriptionField')}
            </Label>
            <Textarea
              id="edit-task-description"
              value={description}
              maxLength={10000}
              rows={3}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="edit-task-owner">{t('remediationHub.edit.owner')}</Label>
            <OwnerCombobox
              id="edit-task-owner"
              label={t('remediationHub.edit.owner')}
              value={owner ?? current}
              suggested={current}
              suggestedLabel={t('remediationHub.split.current')}
              onChange={setOwner}
              users={owners.users}
              groups={owners.groups}
              usersState={owners.usersState}
              groupsState={owners.groupsState}
              access={access}
              search={owners.search}
              canAssign={canAssign}
              consent={consent}
              onConsentChange={setConsent}
            />
          </div>
          {given && (
            <ConfirmNewOption
              id="edit-task-confirm-new"
              checked={confirmNew}
              onCheckedChange={setConfirmNew}
              t={t}
            />
          )}
          <div className="space-y-1">
            <Label htmlFor="edit-task-deadline">{t('remediationHub.accept.deadline')}</Label>
            <Input
              id="edit-task-deadline"
              type="date"
              value={date}
              onChange={(e) => setDate(e.target.value)}
            />
            <p className="text-muted-foreground text-xs">
              {t('remediationHub.accept.deadlineHint')}
            </p>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('remediationHub.actions.cancel')}
          </Button>
          <Button disabled={busy || !dirty || needsConsent} onClick={() => onSave(changes)}>
            {t('remediationHub.edit.save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function CancelTaskDialog({
  open,
  onOpenChange,
  onConfirm,
  busy,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  onConfirm: (note: string) => void
  busy?: boolean
}) {
  const { t } = useTranslation()
  const [note, setNote] = useState('')
  useEffect(() => {
    if (open) setNote('')
  }, [open])
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('remediationHub.cancelTask.title')}</DialogTitle>
          <DialogDescription>{t('remediationHub.cancelTask.description')}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-2">
          <Label htmlFor="cancel-note">{t('remediationHub.cancelTask.reason')}</Label>
          <Textarea
            id="cancel-note"
            value={note}
            maxLength={500}
            onChange={(e) => setNote(e.target.value)}
          />
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('remediationHub.actions.back')}
          </Button>
          <Button
            variant="destructive"
            disabled={busy || !note.trim()}
            onClick={() => onConfirm(note.trim())}
          >
            {t('remediationHub.cancelTask.confirm')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
