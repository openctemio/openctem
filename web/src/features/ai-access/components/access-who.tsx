'use client'

import { Users } from 'lucide-react'

import { UserAvatar } from '@/features/shared/components/user-avatar'
import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import type { AccessEntry } from '../api/use-ai-access'

type Who = Pick<AccessEntry, 'kind' | 'name'> & Partial<AccessEntry>

export const whoName = (e: Who) => toDisplayText(e.name || e.email || '', 200)

/** What stands under the name: whom a group holds, or how else a person has AI. */
export function useWhoFacts(): (e: Who) => string {
  const { t } = useTranslation()
  return (e) => {
    const facts: string[] = []
    if (e.kind === 'group') {
      facts.push(t('aiAccess.members', '{count} members', { count: e.members ?? 0 }))
      if (e.directory) facts.push(t('aiAccess.directory', 'from the company directory'))
      if (e.active === false) facts.push(t('aiAccess.groupOff', 'switched off, gives nobody AI'))
      return facts.join(', ')
    }
    if (e.email && e.name) facts.push(toDisplayText(e.email, 200))
    if (e.external) facts.push(t('aiAccess.external', 'from outside the organization'))
    if (e.active === false) facts.push(t('aiAccess.personOff', 'account disabled'))
    const through = e.through ?? []
    if (through.length === 1) {
      facts.push(
        t('aiAccess.throughOne', 'also through {group}', {
          group: toDisplayText(through[0].name, 100),
        })
      )
    } else if (through.length > 1) {
      facts.push(
        t('aiAccess.throughMany', 'also through {count} groups', { count: through.length })
      )
    }
    return facts.join(', ')
  }
}

export function WhoIcon({ entry }: { entry: Who }) {
  return entry.kind === 'group' ? (
    <span
      aria-hidden
      className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-foreground"
    >
      <Users className="size-4" />
    </span>
  ) : (
    <UserAvatar name={whoName(entry)} size="md" className="shrink-0" />
  )
}
