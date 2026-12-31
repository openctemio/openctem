'use client'

/**
 * Who did something on a record: the person, "via <application>" with the AI
 * mark when an AI or an API key did it for them, and "Former member" when the
 * account is gone. Never an id and never an e-mail address. A system actor
 * or a bare user id is `ActorChip`'s case.
 */

import { useTranslation } from '@/context/i18n-provider'
import type { TranslateVars } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import type { ApiVia } from '../lib/via'
import { UserAvatar } from './user-avatar'
import { ViaLine } from './via-line'

type T = (key: string, fallback?: string, vars?: TranslateVars) => string

/** The name to write; empty when there is none and the account still exists. */
export function actorDisplayName(t: T, name?: string, formerMember?: boolean): string {
  return name?.trim() || (formerMember ? t('actor.former', 'Former member') : '')
}

export interface ActorNameProps {
  /** The person's name; empty reads "Former member". */
  name?: string
  via?: ApiVia
  avatar?: boolean
  className?: string
}

export function ActorName({ name, via, avatar, className }: ActorNameProps) {
  const { t } = useTranslation()
  const label = actorDisplayName(t, name || via?.person?.name, true)
  return (
    <span className={cn('flex min-w-0 items-start gap-1.5', className)}>
      {avatar && <UserAvatar name={label} className="shrink-0" />}
      <span className={cn('min-w-0 break-words', avatar && 'pt-0.5')}>
        {via ? <ViaLine person={label} via={via} /> : label}
      </span>
    </span>
  )
}
