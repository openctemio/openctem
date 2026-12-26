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
