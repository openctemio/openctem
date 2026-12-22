'use client'

import { useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { Permission, usePermissions } from '@/lib/permissions'
import type { Integration } from '@/features/integrations/types/integration.types'
import { defaultProjectKey, usedProjectKeys } from '../lib/connection-mapping'
import type { MappingProfile } from '../types/ticket-mapping.types'
import { CreateMappingDialog } from './create-mapping-dialog'

interface Props {
  integration: Pick<Integration, 'id' | 'name' | 'config' | 'status'>
  /** The mappings of this connection only. */
  profiles: MappingProfile[]
}

/**
 * The Field mapping button of a connection. One mapping opens it; several
 * open a menu (a sheet on a phone) with New mapping last; none opens the
 * create dialog with the site and the default project filled in. A person who
 * may not change mappings sees no button when there is nothing to open.
 */
export function FieldMappingButton({ integration, profiles }: Props) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canManage = can(Permission.IntegrationsManage)
  const [createOpen, setCreateOpen] = useState(false)
  const label = t('ticketMapping.connection.button', 'Field mapping')
  const used = useMemo(() => usedProjectKeys(integration), [integration])

  // Nothing to open, and the create dialog needs a connected site.
  if (profiles.length === 0 && (!canManage || integration.status !== 'connected')) return null

  const dialog = createOpen && (
    <CreateMappingDialog
      open
      onOpenChange={setCreateOpen}
      lockSite
      initial={{
        integrationId: integration.id,
        kind: 'finding',
        projectKey: defaultProjectKey(integration),
        issueTypeId: '',
      }}
    />
  )

  if (profiles.length === 0) {
    return (
      <>
        <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
          {label}
        </Button>
        {dialog}
      </>
    )
  }

  if (profiles.length === 1) {
    return (
      <Button variant="outline" size="sm" asChild>
        <Link href={`/settings/integrations/ticketing/mappings/${profiles[0].id}`}>{label}</Link>
      </Button>
    )
  }

  const items: ActionMenuEntry[] = profiles.map((p) => {
    const name = p.name || t('ticketMapping.list.untitled', 'Untitled mapping')
    return {
      id: p.id,
      href: `/settings/integrations/ticketing/mappings/${p.id}`,
      label: used.has(p.project_key.toUpperCase())
        ? name
        : t('ticketMapping.connection.itemNotUsed', '{name} (Not used)', { name }),
    }
  })
  if (canManage) {
    items.push({
      id: 'new',
      label: t('ticketMapping.list.new', 'New mapping'),
      onSelect: () => setCreateOpen(true),
      section: 'new',
    })
  }

  return (
    <>
      <ActionMenu
        items={items}
        title={integration.name}
        label={t('ticketMapping.connection.menuLabel', 'Field mapping of {name}', {
          name: integration.name,
        })}
        keepMenu
        trigger={
          <Button variant="outline" size="sm">
            {label}
          </Button>
        }
      />
      {dialog}
    </>
  )
}
