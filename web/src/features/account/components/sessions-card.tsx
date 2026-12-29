'use client'

import { useState } from 'react'
import { ChevronDown, Globe, Loader2, LogOut, Monitor, Smartphone } from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { EmptyState, ErrorState, SettingsSection } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatRelative } from '@/lib/format-date'

import { RevokeApiKeysOption } from '@/features/auth/components/revoke-api-keys-option'
import { useRevokeAllSessions, useRevokeSession } from '../api/use-sessions'
import { describeUserAgent, type DeviceKind } from '../lib/user-agent'
import { groupSessions, type SessionGroup } from '../lib/group-sessions'
import type { Session } from '../types/account.types'
import { useTranslation } from '@/context/i18n-provider'

const DEVICE_ICON: Record<DeviceKind, typeof Monitor> = {
  desktop: Monitor,
  mobile: Smartphone,
  other: Globe,
}

interface SessionsCardProps {
  sessions: Session[]
  isLoading: boolean
  /** The sessions could not be read: said here, never "No active sessions". */
  error?: unknown
  onChanged: () => void
  /** API keys the person owns, for the "Also revoke API keys (N)" choice. */
  activeApiKeys?: number
}

/**
 * Active sign-ins of the current user. Signing a session out takes effect on
 * that device's next request.
 */
export function SessionsCard({
  sessions,
  isLoading,
  error,
  onChanged,
  activeApiKeys,
}: SessionsCardProps) {
  const { t } = useTranslation()
  const { revokeSession, isRevoking } = useRevokeSession()
  const { revokeAllSessions, isRevoking: isRevokingAll } = useRevokeAllSessions()
  const [toRevoke, setToRevoke] = useState<Session | null>(null)
  const [confirmAll, setConfirmAll] = useState(false)
  const [revokeKeys, setRevokeKeys] = useState(true)

  const { current, groups } = groupSessions(sessions)
  const others = sessions.filter((x) => !x.is_current)
  const [open, setOpen] = useState<Record<string, boolean>>({})

  async function revokeOne() {
    if (!toRevoke) return
    try {
      await revokeSession(toRevoke.id)
      toast.success(t('account.sessions.revoked', 'Session signed out'))
      setToRevoke(null)
      onChanged()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('account.sessions.revokeFailed', 'Could not sign out the session'))
      )
    }
  }

  async function revokeOthers() {
    try {
      await revokeAllSessions(revokeKeys)
      toast.success(
        t(
          'account.sessions.revokedOthers',
          'Signed out of all other sessions. Connected apps were revoked.'
        )
      )
      setConfirmAll(false)
      onChanged()
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('account.sessions.revokeOthersFailed', 'Could not sign out the other sessions')
        )
      )
    }
  }

  return (
    <SettingsSection
      framed
      card
      id="sessions"
      className="scroll-mt-4"
      title={t('account.sessions.title', 'Devices')}
      actions={
        others.length > 0 && (
          <Button variant="outline" onClick={() => setConfirmAll(true)}>
            {/* No icon below 640px: the label then fits beside the title. */}
            <LogOut aria-hidden className="max-sm:hidden" />
            {t('account.sessions.signOutOthers', 'Sign out other devices')}
          </Button>
        )
      }
    >
      {isLoading ? (
        <div className="space-y-3">
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-16 w-full" />
        </div>
      ) : error && sessions.length === 0 ? (
        <ErrorState
          title={t('account.sessions.errorTitle', 'your sessions')}
          error={error}
          onRetry={onChanged}
        />
      ) : sessions.length === 0 ? (
        <EmptyState
          icon={Monitor}
          title={t('account.sessions.empty', 'No active sessions')}
          card={false}
        />
      ) : (
        <ul>
          {current && <SessionLine session={current} onSignOut={setToRevoke} t={t} />}
          {groups.map((g) =>
            g.sessions.length === 1 ? (
              <SessionLine key={g.key} session={g.sessions[0]} onSignOut={setToRevoke} t={t} />
            ) : (
              <GroupLine
                key={g.key}
                group={g}
                expanded={!!open[g.key]}
                onToggle={() => setOpen((o) => ({ ...o, [g.key]: !o[g.key] }))}
                onSignOut={setToRevoke}
                t={t}
              />
            )
          )}
        </ul>
      )}

      <ConfirmDialog
        open={!!toRevoke}
        onOpenChange={(open) => !open && setToRevoke(null)}
        title={(() => {
          const d = toRevoke ? describeUserAgent(toRevoke.user_agent) : null
          return t('confirm.session.revokeTitle', 'Sign out {device}?', {
            device: d ? `${d.browser} / ${d.os}` : '',
          })
        })()}
        desc={t(
          'confirm.session.revokeDesc',
          'That device is signed out at once and has to sign in again.'
        )}
        confirmText={
          <>
            {isRevoking && <Loader2 className="me-2 h-4 w-4 animate-spin" />}
            {t('confirm.session.revoke', 'Sign out')}
          </>
        }
        destructive
        isLoading={isRevoking}
        handleConfirm={revokeOne}
      />
      <ConfirmDialog
        open={confirmAll}
        onOpenChange={setConfirmAll}
        title={t('confirm.session.revokeOthersTitle', 'Sign out all other sessions?')}
        desc={t(
          'confirm.session.revokeOthersDesc',
          'Every device except this one is signed out at once and has to sign in again.'
        )}
        confirmText={
          <>
            {isRevokingAll && <Loader2 className="me-2 h-4 w-4 animate-spin" />}
            {t('confirm.session.revokeOthers', 'Sign out all others')}
          </>
        }
        destructive
        isLoading={isRevokingAll}
        handleConfirm={revokeOthers}
      >
        <RevokeApiKeysOption
          id="signout-revoke-keys"
          checked={revokeKeys}
          onCheckedChange={setRevokeKeys}
          count={activeApiKeys}
        />
      </ConfirmDialog>
    </SettingsSection>
  )
}

type T = ReturnType<typeof useTranslation>['t']

function deviceName(t: T, browser: string, os: string) {
  return t('account.sessions.browserOn', '{browser} on {os}', {
    browser:
      browser === 'Unknown browser'
        ? t('account.sessions.unknownBrowser', 'Unknown browser')
        : browser,
    os: os === 'unknown device' ? t('account.sessions.unknownDevice', 'unknown device') : os,
  })
}

function detail(t: T, ip: string | undefined, lastActivityAt: string, now = false) {
  return [
    ip ?? t('account.sessions.unknownIp', 'Unknown IP'),
    now
      ? t('account.sessions.activeNow', 'Active now')
      : t('account.sessions.lastActive', 'Last active {when}', {
          when: formatRelative(lastActivityAt),
        }),
  ].join(', ')
}

/** One device: this one (no button) or one other session (Sign out). */
/** The red text button that ends one session: one place, one look. */
function SignOutButton({
  label,
  ariaLabel,
  onClick,
}: {
  label: string
  ariaLabel?: string
  onClick: () => void
}) {
  return (
    <Button
      variant="ghost"
      className="shrink-0 text-destructive hover:text-destructive"
      aria-label={ariaLabel}
      onClick={onClick}
    >
      {label}
    </Button>
  )
}

function SessionLine({
  session: s,
  onSignOut,
  t,
}: {
  session: Session
  onSignOut: (s: Session) => void
  t: T
}) {
  const d = describeUserAgent(s.user_agent)
  const Icon = DEVICE_ICON[d.kind]
  return (
    <li className="border-t border-border-subtle py-3.5">
      <div className="flex min-w-0 items-start gap-3">
        <Icon aria-hidden className="mt-2.5 h-5 w-5 shrink-0 text-muted-foreground" />
        <div className="min-w-0 flex-1 space-y-0.5">
          <div
            data-slot="session-title-line"
            className="flex min-h-control items-center gap-2 max-md:min-h-control-touch"
          >
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <span className="font-medium">{deviceName(t, d.browser, d.os)}</span>
              {s.is_current && (
                <Badge variant="secondary">{t('account.sessions.thisDevice', 'This device')}</Badge>
              )}
            </div>
            {!s.is_current && (
              <SignOutButton
                label={t('account.sessions.signOut', 'Sign out')}
                onClick={() => onSignOut(s)}
              />
            )}
          </div>
          <p className="text-sm text-muted-foreground">
            {detail(t, s.ip_address, s.last_activity_at, s.is_current)}
          </p>
        </div>
      </div>
    </li>
  )
}

/** Several sessions of one browser, system and address: one row that opens. */
function GroupLine({
  group: g,
  expanded,
  onToggle,
  onSignOut,
  t,
}: {
  group: SessionGroup
  expanded: boolean
  onToggle: () => void
  onSignOut: (s: Session) => void
  t: T
}) {
  const Icon = DEVICE_ICON[g.kind]
  const name = deviceName(t, g.browser, g.os)
  const sizeLabel = g.matchesCurrent
    ? t(
        'account.sessions.otherCount',
        '{n, plural, one {# other session} other {# other sessions}}',
        { n: g.sessions.length }
      )
    : t('account.sessions.count', '{n, plural, one {# session} other {# sessions}}', {
        n: g.sessions.length,
      })
  return (
    <li className="border-t border-border-subtle py-3.5">
      <div className="flex min-w-0 items-start gap-3">
        <Icon aria-hidden className="mt-2.5 h-5 w-5 shrink-0 text-muted-foreground" />
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex min-h-control items-center gap-2 max-md:min-h-control-touch">
            <span className="min-w-0 flex-1 truncate font-medium">{name}</span>
            <Button
              variant="ghost"
              className="shrink-0"
              aria-expanded={expanded}
              aria-label={`${name}, ${sizeLabel}`}
              onClick={onToggle}
            >
              {sizeLabel}
              <ChevronDown aria-hidden className={expanded ? 'rotate-180' : undefined} />
            </Button>
          </div>
          <p className="text-sm text-muted-foreground">{detail(t, g.ip, g.lastActivityAt)}</p>
          {expanded && (
            <ul className="mt-2">
              {g.sessions.map((s) => (
                <li
                  key={s.id}
                  className="flex min-h-control items-center gap-2 border-t border-border-subtle py-1.5"
                >
                  <span className="min-w-0 flex-1 truncate text-sm text-muted-foreground">
                    {t('account.sessions.lastActive', 'Last active {when}', {
                      when: formatRelative(s.last_activity_at),
                    })}
                  </span>
                  <SignOutButton
                    label={t('account.sessions.signOut', 'Sign out')}
                    ariaLabel={`${t('account.sessions.signOutSession', 'Sign out session')} ${formatRelative(s.last_activity_at)}`}
                    onClick={() => onSignOut(s)}
                  />
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </li>
  )
}
