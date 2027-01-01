'use client'

import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { formatLockedUntil } from '@/lib/api/locked-until'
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

/** The failures that still count, until when new places are refused, and the last counted one. */
export function FailedSignIns({ user }: Props) {
  const { t } = useTranslation()
  const until = formatLockedUntil(user.locked_until)
  const heldUntil = formatLockedUntil(user.paused_until)
  const reason =
    user.last_failed_login_reason === 'wrong_password'
      ? t('admin.users.failure.wrongPassword', 'wrong password')
      : user.last_failed_login_reason === 'wrong_code'
        ? t('admin.users.failure.wrongCode', 'wrong code')
        : ''
  return (
    <div>
      <span className="tabular-nums">{user.failed_logins}</span>
      {user.locked && until && (
        <p className="text-dense text-muted-foreground">
          {t(
            'admin.users.field.newPlacesRefused',
            'New places are refused until {time}. Browsers and networks this person has used before still work.',
            { time: until }
          )}
        </p>
      )}
      {!!user.paused_places && heldUntil && (
        <p className="text-dense text-muted-foreground" data-testid="paused-places">
          {t('admin.users.field.pausedPlaces', 'Places on hold: {count}, until {time}', {
            count: user.paused_places,
            time: heldUntil,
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
