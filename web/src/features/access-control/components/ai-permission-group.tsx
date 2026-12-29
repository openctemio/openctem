'use client'

import { useId } from 'react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { useTranslation } from '@/context/i18n-provider'
import { useNotListed } from '@/features/ai-access/api/use-ai-access'
import { NoticeRow } from '@/features/shared/components/notice-row'
import { Permission as P, useHasPermission } from '@/lib/permissions'
import { groupAIPermissions, usesAI } from '../lib/ai-permissions'
import { permissionDisplayDescription, permissionDisplayName } from '../lib/permission-text'
import type { Permission } from '../types'

const GROUP: Record<'use' | 'knowledge' | 'manage', string> = {
  use: 'Use',
  knowledge: 'Knowledge',
  manage: 'Manage',
}

/**
 * The permissions for AI in a role, as one group: to use it, its knowledge, and to
 * manage it (docs/specs/ai-rights.md). With `onToggle` each is a checkbox; without
 * it the list says what the role holds. That a person must also be on the list of
 * who can use AI is said where the role lets them use it.
 */
export function AIPermissionGroup({
  permissions,
  held,
  onToggle,
  roleId,
}: {
  permissions: Permission[]
  /** The ids the role has, as chosen on the page. */
  held: string[]
  onToggle?: (id: string) => void
  /** A role that exists: how many of its people are missing on the list. */
  roleId?: string
}) {
  const { t } = useTranslation()
  const base = useId()
  return (
    <div className="space-y-4">
      {usesAI(held) && <AIListNotice roleId={roleId} />}
      {groupAIPermissions(permissions).map((g) => (
        <div key={g.id} role="group" aria-labelledby={`${base}-${g.id}`} className="space-y-3">
          <p id={`${base}-${g.id}`} className="text-cap font-medium text-muted-foreground">
            {t(`org.roleAI.${g.id}`, GROUP[g.id])}
          </p>
          <ul className="space-y-3">
            {g.permissions.map((p) => {
              const id = `${base}-${p.id}`
              const opens = permissionDisplayDescription(t, p)
              const text = (
                <>
                  <span className="block text-body font-medium">{permissionDisplayName(t, p)}</span>
                  {opens && (
                    <span id={`${id}-opens`} className="block text-cap text-muted-foreground">
                      {opens}
                    </span>
                  )}
                </>
              )
              return (
                <li key={p.id} className="flex items-start gap-2.5">
                  {onToggle ? (
                    <>
                      <Checkbox
                        id={id}
                        className="mt-0.5"
                        checked={held.includes(p.id)}
                        aria-describedby={opens ? `${id}-opens` : undefined}
                        onCheckedChange={() => onToggle(p.id)}
                      />
                      <label htmlFor={id} className="min-w-0 flex-1 cursor-pointer">
                        {text}
                      </label>
                    </>
                  ) : (
                    <div className="min-w-0 flex-1">{text}</div>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      ))}
      <p className="border-t pt-3 text-cap text-muted-foreground">
        {t(
          'org.roleAI.others',
          'Only owners and administrators turn AI on, choose the provider and decide what data is sent.'
        )}
      </p>
    </div>
  )
}

/** Using AI needs the list too. The numbers are for whoever may choose who is on it. */
function AIListNotice({ roleId }: { roleId?: string }) {
  const { t } = useTranslation()
  const chooses = useHasPermission(P.AIAccessManage)
  const { data } = useNotListed(chooses && !!roleId, roleId)
  const missing = data?.total ?? 0
  return (
    <NoticeRow
      action={
        roleId && missing > 0 ? (
          <Button asChild variant="outline" size="sm">
            <Link href={`/settings/ai/access?missing=${encodeURIComponent(roleId)}`}>
              {t('org.roleAI.seeWho', 'See who')}
            </Link>
          </Button>
        ) : undefined
      }
    >
      {t('org.roleAI.list', 'A person also has to be on the list of who can use AI.')}
      {missing > 0 &&
        ' ' +
          t('org.roleAI.missing', '{count} of {all} who hold this role are not on it.', {
            count: missing,
            all: data?.holders ?? missing,
          })}
    </NoticeRow>
  )
}
