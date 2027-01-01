'use client'

import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { formatTime } from '@/lib/app-locale'
import type { PlatformUser } from '../types'

type Props = {
  user: Pick<
    PlatformUser,
    | 'locked'
    | 'locked_until'
    | 'failed_logins'
    | 'paused_places'
    | 'paused_until'
    | 'last_failed_login_at'
    | 'last_failed_login_reason'
  >
}

/** The failures that still count, until when the account is locked, and the last counted one. */
export function FailedSignIns({ user }: Props) {
  const { t } = useTranslation()
  const reason =
    user.last_failed_login_reason === 'wrong_password'
      ? t('admin.users.failure.wrongPassword', 'wrong password')
      : user.last_failed_login_reason === 'wrong_code'
        ? t('admin.users.failure.wrongCode', 'wrong code')
        : ''
  return (
    <div>
      <span className="tabular-nums">{user.failed_logins}</span>
      {user.locked && user.locked_until && (
        <span className="text-muted-foreground">
          {' '}
          ({t('admin.users.field.lockedUntil', 'locked until')}{' '}
          {formatTime(new Date(user.locked_until))})
        </span>
      )}
      {!!user.paused_places && user.paused_until && (
        <p className="text-dense text-muted-foreground" data-testid="paused-places">
          {t('admin.users.field.pausedPlaces', 'Places on hold: {count}, until {time}', {
            count: user.paused_places,
            time: formatTime(new Date(user.paused_until)),
          })}
        </p>
      )}
      {user.last_failed_login_at && (
        <p className="text-dense text-muted-foreground" data-testid="last-failure">
          {t('admin.users.field.lastFailure', 'Last counted failure')}{' '}
          <RelativeTime date={user.last_failed_login_at} />
          {reason && `, ${reason}`}
        </p>
      )}
    </div>
  )
}
