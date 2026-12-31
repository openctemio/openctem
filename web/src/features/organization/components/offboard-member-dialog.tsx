'use client'

/**
 * Offboarding wizard (RFC-050 member lifecycle). Shows what the member holds
 * and owns, asks for a new owner for every category of owned work, then
 * offboards: keys revoked, groups / grants / engagements / roles removed, the
 * membership kept as a tombstone. The backend re-checks everything (409
 * reassignment_required, 400 for a target that is not an active member).
 */

import { useTranslation } from '@/context/i18n-provider'
import { useMemo, useState } from 'react'
import { Loader2, UserMinus } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { typedTextMatches } from '@/components/confirm-dialog'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { DetailCallout } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import { offboardMember, useMemberAccessReport, useMembers } from '../api/use-members'
import type { MemberWithUser } from '../types/member.types'
import {
  FINDINGS_TO_QUEUE,
  OFFBOARD_CATEGORY_LABEL,
  type OffboardCategory,
  type OffboardPlanDraft,
  buildOffboardInput,
  missingReassignments,
  reassignCandidates,
  reassignmentConflict,
  requiredReassignments,
} from '../lib/member-lifecycle'
import { MemberAccessReportView } from './member-access-report'

export interface OffboardMemberDialogProps {
  tenantSlug: string | undefined
  /** The member to offboard; null closes the dialog. */
  member: MemberWithUser | null
  onOpenChange: (open: boolean) => void
  onOffboarded: () => void
}

const DRAFT_KEY: Record<OffboardCategory, keyof OffboardPlanDraft> = {
  schedules: 'schedulesTo',
  findings: 'findingsTo',
  assets: 'assetsTo',
}

export function OffboardMemberDialog({
  tenantSlug,
  member,
  onOpenChange,
  onOffboarded,
}: OffboardMemberDialogProps) {
  const { t } = useTranslation()
  const open = !!member
  const { report, isLoading, mutate: reloadReport } = useMemberAccessReport(member?.id)
  // New owners come from the active members only (never a deactivated person).
  const { members, total } = useMembers(open ? tenantSlug : undefined, {
    status: 'active',
    limit: 500,
  })
  const [draft, setDraft] = useState<OffboardPlanDraft>({})
  const [submitting, setSubmitting] = useState(false)
  const [serverMissing, setServerMissing] = useState<OffboardCategory[]>([])
  // Offboarding cannot be undone, so the person's name is typed to confirm.
  const [typed, setTyped] = useState('')

  const candidates = useMemo(
    () => (member ? reassignCandidates(members, member.user_id) : []),
    [members, member]
  )
  const required = report ? requiredReassignments(report) : []
  const missing = report ? missingReassignments(report, draft) : []
  const name = member ? member.name || member.email : ''

  const close = (next: boolean) => {
    if (submitting) return
    if (!next) {
      setDraft({})
      setServerMissing([])
      setTyped('')
    }
    onOpenChange(next)
  }

  const submit = async () => {
    if (!member || !report) return
    setSubmitting(true)
    setServerMissing([])
    try {
      const res = await offboardMember(member.id, buildOffboardInput(report, draft))
      toast.success(
        t(
          'org.lifecycle.offboarded',
          '{name} removed: {keys, plural, one {# key} other {# keys}} revoked, {serviceKeys, plural, one {# service account key} other {# service account keys}} revoked, {groups, plural, one {# group} other {# groups}} removed',
          {
            name,
            keys: res.revoked_keys,
            serviceKeys: res.revoked_service_account_keys ?? 0,
            groups: res.removed_groups,
          }
        )
      )
      setDraft({})
      setTyped('')
      onOpenChange(false)
      onOffboarded()
    } catch (error) {
      const conflict = reassignmentConflict(error)
      if (conflict) {
        // Their holdings changed since the report loaded: show it again.
        setServerMissing(conflict)
        void reloadReport()
      } else {
        toast.error(
          getErrorMessage(error, t('org.lifecycle.offboardFailed', 'Could not remove the member'))
        )
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {t('org.lifecycle.offboardTitle', 'Remove {name} from the organization?', { name })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'org.lifecycle.offboardDesc',
              "Their access ends permanently: API keys are revoked and their access groups, grants, pentest engagements and roles are removed. Their membership stays as a record so history keeps their name; inviting them again later starts from zero. To pause access instead, disable them. You will be asked to verify it's you."
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="grid gap-4">
          <MemberAccessReportView report={report} isLoading={isLoading} />

          {report && required.length > 0 && (
            <div className="space-y-4 border-t pt-4" data-testid="offboard-reassignment">
              <p className="text-sm font-medium">
                {t('org.lifecycle.handOver', 'Hand their work to someone else')}
              </p>
              {required.map((category) => {
                const key = DRAFT_KEY[category]
                const id = `offboard-${category}`
                return (
                  <div key={category} className="grid gap-1.5">
                    <Label htmlFor={id}>{OFFBOARD_CATEGORY_LABEL[category]}</Label>
                    <Select
                      value={draft[key] ?? ''}
                      onValueChange={(v) => setDraft((d) => ({ ...d, [key]: v }))}
                    >
                      <SelectTrigger id={id} aria-label={OFFBOARD_CATEGORY_LABEL[category]}>
                        <SelectValue
                          placeholder={t('org.lifecycle.chooseOwner', 'Choose a new owner')}
                        />
                      </SelectTrigger>
                      <SelectContent>
                        {category === 'findings' && (
                          <SelectItem value={FINDINGS_TO_QUEUE}>
                            {t('org.lifecycle.returnToQueue', 'Return to the queue (unassigned)')}
                          </SelectItem>
                        )}
                        {candidates.map((c) => (
                          <SelectItem key={c.user_id} value={c.user_id}>
                            {c.name || c.email}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )
              })}
              {total > members.length && members.length > 0 && (
                <p className="text-xs text-muted-foreground">
                  {t(
                    'org.lifecycle.firstMembersOnly',
                    'The lists stop at {count} of {total}, by name.',
                    { count: members.length, total }
                  )}
                </p>
              )}
            </div>
          )}

          {serverMissing.length > 0 && (
            <DetailCallout
              tone="warning"
              title={t('org.lifecycle.stillNeedsOwner', 'Something still needs a new owner')}
            >
              {t(
                'org.lifecycle.holdingsChanged',
                '{categories}. Their holdings changed while this dialog was open; choose a new owner and try again.',
                { categories: serverMissing.map((c) => OFFBOARD_CATEGORY_LABEL[c]).join(', ') }
              )}
            </DetailCallout>
          )}
          <div className="grid gap-1.5 border-t pt-4">
            <Label htmlFor="offboard-confirm" className="font-normal">
              {t('org.lifecycle.typeName', 'Type {name} to confirm', { name })}
            </Label>
            <Input
              id="offboard-confirm"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => close(false)} disabled={submitting}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button
            variant="destructive"
            onClick={() => void submit()}
            disabled={
              submitting ||
              isLoading ||
              !report ||
              missing.length > 0 ||
              !typedTextMatches(typed, name)
            }
          >
            {submitting ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <UserMinus className="h-4 w-4" />
            )}
            {t('org.lifecycle.offboardButton', 'Remove {name}', { name })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
