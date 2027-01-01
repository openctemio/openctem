'use client'

import { ChevronRight } from 'lucide-react'

import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useTranslation } from '@/context/i18n-provider'
import { useNotListed } from '@/features/ai-access/api/use-ai-access'
import { NoticeRow } from '@/features/shared/components/notice-row'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'

import { AI_PARTS } from '../lib/ai-permissions'
import { permissionDisplayDescription, permissionDisplayName } from '../lib/permission-text'
import type { PermissionModule, Permission as PermissionRow } from '../types'

/** With one of these a person uses AI, once they are on the list too. */
const USES_AI: readonly string[] = [Permission.AITriageTrigger, Permission.AIWorkTake]

interface AIPermissionGroupProps {
  /** The AI module of the role editor, already narrowed by the search. */
  module: PermissionModule
  selected: readonly string[]
  onToggle: (permissionId: string) => void
  open: boolean
  onOpenChange: () => void
  /** A role that exists: the notice says how many of its people are not on the list. */
  roleId?: string
}

/**
 * The AI permissions of a role: one row each, in three parts. There is no box
 * that ticks the whole group, so managing AI is never given by accident.
 */
export function AIPermissionGroup({
  module,
  selected,
  onToggle,
  open,
  onOpenChange,
  roleId,
}: AIPermissionGroupProps) {
  const { t } = useTranslation()
  const byId = new Map(module.permissions.map((p) => [p.id, p]))
  const listed = new Set(AI_PARTS.flatMap((p) => p.permissions))
  const partNames = {
    use: t('org.aiRights.part.use', 'Using AI'),
    knowledge: t('org.aiRights.part.knowledge', 'Knowledge for AI'),
    manage: t('org.aiRights.part.manage', 'Managing AI'),
  }
  const parts = [
    ...AI_PARTS.map((part) => ({
      id: part.id as string,
      title: partNames[part.id],
      rows: part.permissions.flatMap((id) => byId.get(id) ?? []),
    })),
    // A permission the console does not know yet is still shown.
    { id: 'other', title: '', rows: module.permissions.filter((p) => !listed.has(p.id)) },
  ].filter((part) => part.rows.length > 0)
  const count = module.permissions.filter((p) => selected.includes(p.id)).length

  const row = (p: PermissionRow) => {
    const checked = selected.includes(p.id)
    const needsGive =
      p.id === Permission.AIWorkTake && checked && !selected.includes(Permission.AITriageTrigger)
    const inputId = `ai-permission-${p.id}`
    return (
      <li key={p.id} className="flex gap-3">
        <Checkbox
          id={inputId}
          className="mt-0.5"
          checked={checked}
          onCheckedChange={() => onToggle(p.id)}
          aria-label={permissionDisplayName(t, p)}
          aria-describedby={`${inputId}-line`}
        />
        <label
          htmlFor={inputId}
          className="min-h-11 min-w-0 flex-1 cursor-pointer sm:min-h-0"
          title={`${p.id}: ${permissionDisplayDescription(t, p)}`}
        >
          <span className="block text-sm font-medium">{permissionDisplayName(t, p)}</span>
          <span id={`${inputId}-line`} className="block text-xs text-muted-foreground">
            {t(`org.aiRights.line.${p.id.replace(/:/g, '.')}`, permissionDisplayDescription(t, p))}
          </span>
          {needsGive && (
            <span className="block text-xs text-warning">
              {t('org.aiRights.needsGive', 'Also needs the Give findings to AI permission')}
            </span>
          )}
        </label>
      </li>
    )
  }

  return (
    <Collapsible open={open} onOpenChange={onOpenChange}>
      <div className="rounded-lg border bg-card" data-testid="ai-permissions">
        <CollapsibleTrigger asChild>
          <button
            type="button"
            className="flex min-h-11 w-full items-center gap-2 rounded-lg p-3 text-start hover:bg-muted/50"
          >
            <ChevronRight
              className={cn(
                'h-4 w-4 text-muted-foreground transition-transform',
                open && 'rotate-90'
              )}
              aria-hidden="true"
            />
            <span className="text-sm font-medium">{module.name}</span>
            <Badge variant="secondary" className="ms-auto">
              {t('org.aiRights.count', '{selected} of {total}', {
                selected: count,
                total: module.permissions.length,
              })}
            </Badge>
          </button>
        </CollapsibleTrigger>
        <CollapsibleContent>
          <div className="mx-3 mb-3">
            <AIListNotice
              roleId={USES_AI.some((id) => selected.includes(id)) ? roleId : undefined}
            />
          </div>
          {parts.map((part) => (
            <section key={part.id} className="border-t p-3">
              {part.title && <h4 className="mb-3 text-sm font-semibold">{part.title}</h4>}
              <ul className="space-y-3">{part.rows.map(row)}</ul>
            </section>
          ))}
          <p className="border-t p-3 text-xs text-muted-foreground">
            {t(
              'org.aiRights.footer',
              'Turning AI on, choosing the provider and the data that is sent: owners and administrators only.'
            )}
          </p>
        </CollapsibleContent>
      </div>
    </Collapsible>
  )
}

/** Using AI needs the list too. The number is for whoever may choose who is on it. */
function AIListNotice({ roleId }: { roleId?: string }) {
  const { t } = useTranslation()
  const chooses = useHasPermission(Permission.AIAccessManage)
  const { data } = useNotListed(chooses && !!roleId, roleId)
  const missing = data?.total ?? 0
  return (
    <NoticeRow
      action={
        roleId && missing > 0 ? (
          <Button asChild variant="outline" size="sm">
            <Link href={`/settings/ai/access?missing=${encodeURIComponent(roleId)}`}>
              {t('org.aiRights.seeWho', 'See who')}
            </Link>
          </Button>
        ) : undefined
      }
    >
      {t(
        'org.aiRights.listNotice',
        'Holders of this role must also be on the Who can use AI list.'
      )}
      {missing > 0 &&
        ' ' +
          t('org.aiRights.missing', '{count} of {all} who hold this role are not on it.', {
            count: missing,
            all: data?.holders ?? missing,
          })}
    </NoticeRow>
  )
}
