'use client'

import { useMemo, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTenant } from '@/context/tenant-provider'
import { useTranslation } from '@/context/i18n-provider'
import { useMembers } from '@/features/organization/api/use-members'
import { dateInputDaysFromNow } from '@/features/organization/lib/external-access'
import { PickList, type PickRow } from '@/features/shared/components/pick-list'
import { UserAvatar } from '@/features/shared/components/user-avatar'
import { useSearchQuery } from '@/hooks/use-search-query'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'

import { useAddGroupMember, useGroupMembers } from '../../api/use-groups'
import { MemberRoleConfig, type GroupMemberRole } from '../../types'
import {
  DEFAULT_EXTERNAL_MEMBERSHIP_DAYS,
  MembershipEndFields,
  membershipEndISO,
  type MembershipEnd,
} from './membership-end'
import { TeamGains } from './team-gains'

/** How many people one press adds: each one is a request of its own. */
export const ADD_MEMBERS_MAX = 50
const PAGE = 50

interface AddMemberDialogProps {
  groupId: string
  open: boolean
  onOpenChange: (open: boolean) => void
  /** An external team: every member needs an end date. */
  requireEnd: boolean
  /**
   * The team carries a full-data role: people outside the organization are
   * listed but cannot be chosen (the API refuses them, TEAM_EXTERNAL_FULL_DATA).
   */
  carriesFullData?: boolean
  /** Somebody was added, also when others were refused. */
  onAdded: () => void
}

/** Adds people of the organization to a team: search, tick several, add. */
export function AddMemberDialog({ open, onOpenChange, ...rest }: AddMemberDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* The content is made anew each time, so nothing chosen before is left. */}
      {open && <AddMembers {...rest} onClose={() => onOpenChange(false)} />}
    </Dialog>
  )
}

function AddMembers({
  groupId,
  requireEnd,
  carriesFullData = false,
  onAdded,
  onClose,
}: Omit<AddMemberDialogProps, 'open' | 'onOpenChange'> & { onClose: () => void }) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const [typed, setTyped] = useState('')
  const { term } = useSearchQuery(typed)
  const people = useMembers(currentTenant?.slug, {
    account: 'person',
    search: term || undefined,
    limit: PAGE,
  })
  // Who is in already is marked; on a team larger than one page the rest is
  // said by the API when they are added.
  const { members: inTeam, mutate: rereadTeam } = useGroupMembers(groupId, { limit: 100 })
  const { addMember } = useAddGroupMember(groupId)

  const [chosen, setChosen] = useState<Map<string, string>>(new Map())
  const [role, setRole] = useState<GroupMemberRole>('member')
  const [end, setEnd] = useState<MembershipEnd>({
    // An external team proposes an end date; the API requires one.
    endsOn: requireEnd ? dateInputDaysFromNow(DEFAULT_EXTERNAL_MEMBERSHIP_DAYS) : '',
    reason: '',
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const memberIds = useMemo(() => new Set(inTeam.map((m) => m.user_id || m.id)), [inTeam])
  const nameOf = (m: { name: string; email: string }) => toDisplayText(m.name || m.email, 200)
  const loading = !currentTenant || people.isLoading
  const rows: PickRow[] | undefined = loading
    ? undefined
    : people.members.map((m) => ({
        key: m.user_id,
        name: nameOf(m),
        facts: m.name && m.email ? toDisplayText(m.email, 200) : undefined,
        icon: <UserAvatar name={nameOf(m)} size="md" className="shrink-0" />,
        taken: memberIds.has(m.user_id)
          ? t('org.teamAddMember.in', 'In the team')
          : carriesFullData && m.kind === 'external'
            ? t('org.teamAddMember.outside', 'Outside organization')
            : undefined,
      }))
  const anyBlocked = carriesFullData && people.members.some((m) => m.kind === 'external')
  const tooMany = chosen.size > ADD_MEMBERS_MAX

  const tick = (keys: string[], on: boolean) => {
    setError(undefined)
    setChosen((before) => {
      const next = new Map(before)
      for (const k of keys) {
        const m = people.members.find((p) => p.user_id === k)
        if (on) next.set(k, m ? nameOf(m) : k)
        else next.delete(k)
      }
      return next
    })
  }

  const add = async () => {
    if (busy || chosen.size === 0 || tooMany) return
    setBusy(true)
    setError(undefined)
    let added = 0
    const left = new Map(chosen)
    let refusal: { name: string; err: unknown } | undefined
    for (const [userId, name] of chosen) {
      try {
        await addMember({
          user_id: userId,
          role,
          expires_at: membershipEndISO(end.endsOn),
          expiry_reason: end.endsOn ? end.reason.trim() || undefined : undefined,
        })
        added++
        left.delete(userId)
      } catch (err) {
        // In the team already (a list longer than the page read above).
        if (err instanceof ApiClientError && err.statusCode === 409) {
          left.delete(userId)
          continue
        }
        // The rest would meet the same answer (a right, a code, a lost
        // connection): stop, say who is in and who is not.
        refusal = { name, err }
        break
      }
    }
    if (added > 0) {
      void rereadTeam()
      onAdded()
    }
    if (!refusal) {
      toast.success(
        t('org.teamAddMember.added', '{count, plural, one {# person} other {# people}} added', {
          count: added,
        })
      )
      onClose()
      return
    }
    const why = getErrorMessage(
      refusal.err,
      t('org.teamSheet.memberAddFailed', 'Could not add the member')
    )
    setChosen(left)
    setError(
      added > 0
        ? t(
            'org.teamAddMember.partly',
            '{added} added. {name} was not, and {left} are still chosen: {why}',
            { added, name: refusal.name, left: left.size, why }
          )
        : why
    )
    setBusy(false)
  }

  return (
    <DialogContent size="md">
      <DialogHeader>
        <DialogTitle>{t('org.teamAddMember.title', 'Add members')}</DialogTitle>
        <DialogDescription className="sr-only">
          {t('org.teamAddMember.desc', 'Choose people of your organization to add to this team.')}
        </DialogDescription>
      </DialogHeader>
      <DialogBody className="space-y-4">
        <PickList
          label={t('org.teamAddMember.people', 'People')}
          searchPlaceholder={t('org.teamAddMember.search', 'Search people…')}
          search={typed}
          onSearch={setTyped}
          rows={rows}
          total={people.total}
          error={people.error}
          onRetry={() => void people.mutate()}
          chosen={new Set(chosen.keys())}
          onTick={tick}
          disabled={busy}
        />
        {anyBlocked && (
          <p className="text-cap text-muted-foreground" data-testid="add-member-outside-note">
            {t(
              'org.teamAddMember.outsideNote',
              'This team gives full data access, so people outside your organization cannot join it. Give them a role directly instead.'
            )}
          </p>
        )}
        <div className="space-y-2">
          <Label htmlFor="add-member-role">{t('org.teamAddMember.role', 'Role in the team')}</Label>
          <Select value={role} onValueChange={(v) => setRole(v as GroupMemberRole)} disabled={busy}>
            <SelectTrigger id="add-member-role">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(MemberRoleConfig) as GroupMemberRole[]).map((r) => (
                <SelectItem key={r} value={r}>
                  {t(`org.teamAddMember.roles.${r}`, MemberRoleConfig[r].label)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <TeamGains groupId={groupId} enabled carriesFullData={carriesFullData} />
        <MembershipEndFields
          idPrefix="add-member"
          value={end}
          onChange={setEnd}
          required={requireEnd}
          disabled={busy}
        />
      </DialogBody>
      <DialogSubmitError
        message={
          tooMany
            ? t('org.teamAddMember.tooMany', 'Choose at most {max} at once.', {
                max: ADD_MEMBERS_MAX,
              })
            : error
        }
      />
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
          {t('common.cancel', 'Cancel')}
        </Button>
        <Button
          type="button"
          onClick={() => void add()}
          disabled={busy || chosen.size === 0 || tooMany || (requireEnd && !end.endsOn)}
        >
          {busy && <Loader2 className="animate-spin" aria-hidden />}
          {chosen.size > 0
            ? t('org.teamAddMember.submitCount', 'Add {count}', { count: chosen.size })
            : t('org.teamAddMember.submit', 'Add')}
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}
