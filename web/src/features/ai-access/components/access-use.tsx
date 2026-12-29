'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { roleDisplayName } from '@/features/access-control/lib/system-role'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useFormatList } from '@/lib/format-list'
import { Permission, useHasPermission } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import type { AccessEntry } from '../api/use-ai-access'

/** The roles of a person on the list; the people of a group each have their own. */
export function AccessRoles({ entry }: { entry: AccessEntry }) {
  const { t } = useTranslation()
  const formatList = useFormatList()
  if (entry.kind === 'group') return <>{t('aiAccess.roles.group', 'Different roles')}</>
  const names = (entry.roles ?? []).map((r) => toDisplayText(roleDisplayName(t, r), 100))
  if (names.length === 0) return <EmptyCell title={t('aiAccess.roles.none', 'No role')} />
  return <>{formatList(names)}</>
}

/** What somebody on the list can use AI for, by their role. */
export function AccessUse({ entry }: { entry: AccessEntry }) {
  const { t } = useTranslation()
  const readsRoles = useHasPermission(Permission.RolesRead)
  if (entry.kind === 'group') {
    return <>{t('aiAccess.uses.group', "Depends on each person's role")}</>
  }
  if (entry.active === false) return <>{t('aiAccess.uses.nothing', 'Nothing now')}</>
  if (entry.can_give_findings !== false) {
    return <>{t('aiAccess.uses.all', 'Findings, chat, own AI app')}</>
  }
  const role = entry.roles?.length === 1 ? entry.roles[0] : undefined
  return (
    <div>
      {t('aiAccess.uses.some', 'Chat and own AI app only')}
      <p className="text-cap text-muted-foreground">
        {t('aiAccess.uses.why', 'Their role does not give findings to AI.')}
        {readsRoles && role && (
          <>
            {' '}
            <Link
              href={`/settings/roles?role=${encodeURIComponent(role.id)}`}
              className="text-foreground underline underline-offset-2"
            >
              {t('aiAccess.uses.see', 'See role')}
            </Link>
          </>
        )}
      </p>
    </div>
  )
}
