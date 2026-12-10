'use client'

import { accountStatusLabel } from '../lib/value-labels'
import { MailWarning, ShieldCheck } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { SignalChip } from '@/components/ui/signal-chip'
import { Tag } from '@/components/ui/tag'
import { TonePill, type PillTone } from '@/features/shared/components/tone-pill'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import type { PlatformUser } from '../types'

/**
 * One mark, drawn by the shared label primitive of its meaning: the account
 * state as the state pill (icon and text, as on the Organizations list), a
 * role as a Tag, a sign-in fact as a SignalChip. No mark carries a colour
 * class of its own.
 */
type Mark = { key: string; label: string } & (
  | { kind: 'state'; tone: PillTone }
  | { kind: 'role' }
  | { kind: 'fact'; icon: typeof ShieldCheck; alert?: boolean }
)

/**
 * The room a list row gives the marks (the Users list's State column, 208
 * px less its padding) and what a mark takes in it: the badge's padding and
 * border plus 6.2 px a character of its 12 px text (measured 5.3 to 5.9 in
 * en and vi). An estimate on the safe side, so the marks drawn are never cut.
 */
const ROW_ROOM = 184
/** Room a mark takes besides its text: the state pill's icon, a tag's padding, a chip's icon and padding. */
const CHROME = { state: 18, role: 22, fact: 30 } as const
const CHAR_PX = 6.2
const GAP = 4
const MORE_PX = 30
const markWidth = (label: string, chrome: number) => chrome + label.length * CHAR_PX

/** The marks that fit one row line, keeping room for the "+n" of the others. */
export function marksThatFit(
  labels: string[],
  room = ROW_ROOM,
  chromes: number[] = labels.map(() => CHROME.role)
): number {
  let used = 0
  for (let i = 0; i < labels.length; i++) {
    const next = used + (i ? GAP : 0) + markWidth(labels[i], chromes[i] ?? CHROME.role)
    const restRoom = i < labels.length - 1 ? GAP + MORE_PX : 0
    if (next + restRoom > room) return Math.max(1, i)
    used = next
  }
  return labels.length
}

/**
 * Sign-in state of one account: the state first (erased, blocked, locked,
 * suspended, active), then platform admin, unverified email and MFA.
 * `oneLine` is a list row: the marks that fit, then "+n" naming the others in
 * its tooltip; the account page shows every mark.
 */
export function PlatformUserBadges({
  user,
  oneLine = false,
}: {
  oneLine?: boolean
  user: Pick<
    PlatformUser,
    | 'erased'
    | 'is_platform_admin'
    | 'locked'
    | 'blocked'
    | 'status'
    | 'email_verified'
    | 'mfa_enabled'
  >
}) {
  const { t } = useTranslation()
  const plain =
    !user.erased &&
    !user.is_platform_admin &&
    !user.locked &&
    !user.blocked &&
    user.status === 'active' &&
    user.email_verified
  const marks: Mark[] = []
  if (user.erased)
    marks.push({
      key: 'erased',
      label: t('admin.users.badge.erased', 'Erased'),
      kind: 'state',
      tone: 'muted',
    })
  if (user.blocked && !user.erased)
    marks.push({
      key: 'blocked',
      label: t('admin.users.badge.blocked', 'Blocked'),
      kind: 'state',
      tone: 'destructive',
    })
  if (user.locked)
    marks.push({
      key: 'locked',
      label: t('admin.users.badge.locked', 'Locked'),
      kind: 'state',
      tone: 'destructive',
    })
  if (user.status !== 'active' && !user.erased && !user.blocked)
    marks.push({
      key: 'status',
      label: accountStatusLabel(t, user.status),
      kind: 'state',
      tone: 'warning',
    })
  if (plain)
    marks.push({
      key: 'active',
      label: t('admin.users.badge.active', 'Active'),
      kind: 'state',
      tone: 'success',
    })
  if (user.is_platform_admin)
    marks.push({
      key: 'admin',
      label: t('admin.users.badge.admin', 'Platform admin'),
      kind: 'role',
    })
  if (!user.email_verified)
    marks.push({
      key: 'unverified',
      label: t('admin.users.badge.unverified', 'Email not verified'),
      kind: 'fact',
      icon: MailWarning,
      alert: true,
    })
  if (user.mfa_enabled)
    marks.push({
      key: 'mfa',
      label: t('admin.users.badge.mfa', 'Two-factor on'),
      kind: 'fact',
      icon: ShieldCheck,
    })

  if (!oneLine) {
    return (
      <div data-slot="platform-user-badges" className="flex flex-wrap gap-1">
        {marks.map(markBadge)}
      </div>
    )
  }
  // A list row: on a phone the card's chip (the state and "+n"), from 768 px
  // the marks that fit the column (marksThatFit). A first mark wider than its
  // room (a long translation) ends in an ellipsis.
  const group = (shown: number, className: string) => {
    const hidden = marks.slice(shown)
    return (
      <div
        data-slot="platform-user-badges"
        className={cn('min-w-0 gap-1 flex-nowrap *:shrink-0 [&>*:first-child]:shrink', className)}
      >
        {marks.slice(0, shown).map(markBadge)}
        {hidden.length > 0 && (
          <Badge variant="outline" title={hidden.map((m) => m.label).join(', ')}>
            +{hidden.length}
            <span className="sr-only">{hidden.map((m) => m.label).join(', ')}</span>
          </Badge>
        )}
      </div>
    )
  }
  return (
    <>
      {group(Math.min(1, marks.length), 'flex md:hidden')}
      {group(
        marksThatFit(
          marks.map((m) => m.label),
          ROW_ROOM,
          marks.map((m) => CHROME[m.kind])
        ),
        'hidden md:flex'
      )}
    </>
  )
}

function markBadge(m: Mark) {
  const text = (
    <span data-cut-tooltip title={m.label} className="truncate">
      {m.label}
    </span>
  )
  if (m.kind === 'state')
    return <TonePill key={m.key} tone={m.tone} state={m.key} label={text} className="min-w-0" />
  if (m.kind === 'role') return <Tag key={m.key} label={m.label} />
  return (
    <SignalChip
      key={m.key}
      icon={m.icon}
      tone={m.alert ? 'alert' : 'neutral'}
      // A long translation ends in an ellipsis inside the chip, never over the "+n" beside it.
      className="min-w-0 overflow-hidden [&>span:first-child]:min-w-0"
    >
      {text}
    </SignalChip>
  )
}
