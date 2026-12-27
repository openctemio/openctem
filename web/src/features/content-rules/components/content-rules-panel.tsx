'use client'

import { permissionName } from '@/lib/permissions/permission-name'
import { nameOrUntitled } from '@/lib/display-name'
import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Package, Pencil, Plus, ScanSearch, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  DataTableColumnHeader,
  DataTableRowActions,
  EmptyState,
  ErrorState,
  GatedButton,
  PageStack,
  RelativeTime,
  SettingsSection,
  type RowAction,
} from '@/features/shared'
import { StackedCell } from '@/features/shared/components/stacked-cell'
import { formatNumber } from '@/lib/app-locale'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, usePermissions } from '@/lib/permissions'

import {
  deleteContentRule,
  invalidateContentRules,
  updateContentRule,
  useContentRules,
} from '../api/use-content-rules'
import type { ContentRule, ContentRulePack } from '../types'
import { ContentRuleDialog } from './content-rule-dialog'

/** Settings, Scanning, Detection rules. Reading needs scans:content:read, changes scans:content:write. */
export function ContentRulesPanel() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canRead = can(Permission.ContentPacksRead)
  const canWrite = can(Permission.ContentPacksWrite)
  const { data, error, isLoading, mutate } = useContentRules(canRead)
  const [editing, setEditing] = useState<ContentRule | 'new' | null>(null)
  const [deleting, setDeleting] = useState<ContentRule | null>(null)
  const [toggling, setToggling] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const rules = useMemo(() => data?.items ?? [], [data])
  const platform = data?.platform ?? []
  const query = searchQuery.trim().toLowerCase()
  const filtered = useMemo(
    () =>
      query
        ? rules.filter((r) =>
            [r.name, r.rule_id, r.rule?.description].some((v) => v?.toLowerCase().includes(query))
          )
        : rules,
    [rules, query]
  )
  const atLimit = !!data && rules.length >= data.limit
  const noWrite = t(
    'contentRules.noWrite',
    'You need the “{permission}” permission to change detection rules',
    { permission: permissionName('scans:content:write', t) }
  )
  const untitled = t('contentRules.untitled', 'Untitled rule')
  const kindLabel = (k: string) =>
    k === 'secret-rules'
      ? t('contentRules.kind.secret-rules', 'Sensitive data')
      : t('contentRules.kind.web-fingerprints', 'Technology')

  if (error) {
    return (
      <ErrorState
        title={t('contentRules.title', 'Detection rules')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  async function toggle(r: ContentRule, enabled: boolean) {
    setToggling(r.id)
    try {
      await updateContentRule(r.id, { enabled })
      await invalidateContentRules()
    } catch (e) {
      toast.error(getErrorMessage(e, t('contentRules.toast.saveFailed', 'Could not save the rule')))
    } finally {
      setToggling(null)
    }
  }

  // Edit and Delete stay in the menu for a reader without the write
  // permission, disabled with the reason (as the buttons were before).
  const rowMenu = (r: ContentRule) => {
    const name = nameOrUntitled(r.name, t, untitled)
    const actions: RowAction[] = [
      {
        label: t('contentRules.edit', 'Edit'),
        icon: Pencil,
        disabled: !canWrite,
        disabledReason: canWrite ? undefined : noWrite,
        onClick: () => setEditing(r),
      },
      {
        label: t('contentRules.delete', 'Delete'),
        icon: Trash2,
        destructive: true,
        separatorBefore: true,
        disabled: !canWrite,
        disabledReason: canWrite ? undefined : noWrite,
        onClick: () => setDeleting(r),
      },
    ]
    return (
      <DataTableRowActions
        title={name}
        label={t('common.rowActions.actionsFor', 'Actions for {name}', { name })}
        actions={actions}
      />
    )
  }

  const ruleLabel = t('contentRules.col.rule', 'Rule')
  const kindColLabel = t('contentRules.col.kind', 'Kind')
  const versionLabel = t('contentRules.col.version', 'Version')
  const updatedLabel = t('contentRules.col.updated', 'Updated')
  const enabledLabel = t('contentRules.col.enabled', 'In use')
  const columns: ColumnDef<ContentRule>[] = [
    {
      accessorKey: 'name',
      meta: { kind: 'name', label: ruleLabel },
      enableHiding: false,
      header: ({ column }) => <DataTableColumnHeader column={column} title={ruleLabel} />,
      cell: ({ row }) => (
        <StackedCell
          truncate
          primary={row.original.name}
          secondary={row.original.rule_id}
          fallback={untitled}
        />
      ),
    },
    {
      id: 'kind',
      accessorFn: (r) => kindLabel(r.kind),
      meta: { kind: 'text', label: kindColLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={kindColLabel} />,
      cell: ({ getValue }) => getValue<string>(),
    },
    {
      accessorKey: 'version',
      meta: { kind: 'number', label: versionLabel, dropOrder: 1 },
      header: ({ column }) => <DataTableColumnHeader column={column} title={versionLabel} />,
      cell: ({ row }) => (
        <span className="tabular-nums">
          {formatNumber(row.original.version, { useGrouping: false })}
        </span>
      ),
    },
    {
      accessorKey: 'updated_at',
      meta: { kind: 'datetime-recent', label: updatedLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={updatedLabel} />,
      cell: ({ row }) => <RelativeTime date={row.original.updated_at} past />,
    },
    {
      accessorKey: 'enabled',
      meta: { kind: 'status', label: enabledLabel },
      enableSorting: false,
      header: enabledLabel,
      cell: ({ row }) => (
        <Switch
          checked={row.original.enabled}
          disabled={!canWrite || toggling === row.original.id}
          onCheckedChange={(v) => void toggle(row.original, v)}
          aria-label={t('contentRules.toggleNamed', 'Use {name}', {
            name: nameOrUntitled(row.original.name, t, untitled),
          })}
        />
      ),
    },
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableSorting: false,
      enableHiding: false,
      cell: ({ row }) => rowMenu(row.original),
    },
  ]

  const packLabel = t('contentRules.platform.col.pack', 'Pack')
  const packVersionLabel = t('contentRules.platform.col.version', 'Version')
  const packRulesLabel = t('contentRules.platform.col.rules', 'Rules')
  const packChecksumLabel = t('contentRules.platform.col.checksum', 'Checksum')
  const packColumns: ColumnDef<ContentRulePack>[] = [
    {
      accessorKey: 'pack',
      meta: { kind: 'name', label: packLabel },
      enableHiding: false,
      header: ({ column }) => <DataTableColumnHeader column={column} title={packLabel} />,
      cell: ({ row }) => <StackedCell truncate primary={row.original.pack} />,
    },
    {
      id: 'kind',
      accessorFn: (p) => kindLabel(p.kind),
      meta: { kind: 'text', label: kindColLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={kindColLabel} />,
      cell: ({ getValue }) => getValue<string>(),
    },
    {
      accessorKey: 'version',
      meta: { kind: 'text', label: packVersionLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={packVersionLabel} />,
      cell: ({ row }) => <span className="tabular-nums">{row.original.version}</span>,
    },
    {
      accessorKey: 'rules',
      meta: { kind: 'number', label: packRulesLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={packRulesLabel} />,
      cell: ({ row }) => <span className="tabular-nums">{formatNumber(row.original.rules)}</span>,
    },
    {
      // The start of the pack's checksum, the whole value in the title: what
      // a scan record cites to show which pack version matched.
      accessorKey: 'digest',
      meta: { kind: 'id', label: packChecksumLabel, dropOrder: 1 },
      enableSorting: false,
      header: packChecksumLabel,
      cell: ({ row }) => (
        <code className="text-muted-foreground" title={row.original.digest}>
          {row.original.digest.replace(/^sha256:/, '').slice(0, 12)}
        </code>
      ),
    },
  ]

  return (
    <PageStack data-testid="content-rules-panel">
      <SettingsSection
        framed
        id="content-rules-platform"
        testId="content-rule-packs"
        title={t('contentRules.platform.title', 'Platform rules')}
        description={t(
          'contentRules.platform.description',
          'Curated by the platform and updated with it. Every scan result is matched with them and with your rules.'
        )}
      >
        <DataTable
          columns={packColumns}
          data={platform}
          getRowId={(p) => p.digest}
          isLoading={isLoading && !data}
          caption={t('contentRules.platform.title', 'Platform rules')}
          showToolbar={false}
          showSearch={false}
          showColumnToggle={false}
          showPagination={false}
          pageSize={500}
          emptyState={
            <EmptyState
              icon={Package}
              title={t('contentRules.platform.none', 'No platform rule pack is installed yet.')}
            />
          }
        />
      </SettingsSection>

      {/* The action shares the title's line; the description takes the
          whole width under them (never a button alone on a row). */}
      <SettingsSection
        framed
        id="content-rules-yours"
        rows="table"
        title={t('contentRules.yours.title', 'Your rules')}
        description={t(
          'contentRules.yours.description',
          'Name your own products, or find your own key formats and internal names. They apply to your organization only.'
        )}
        actions={
          <GatedButton
            allowed={canWrite && !atLimit}
            reason={
              canWrite
                ? t('contentRules.atLimit', 'An organization has at most {count} rules', {
                    count: data?.limit ?? 0,
                  })
                : noWrite
            }
            size="sm"
            onClick={() => setEditing('new')}
          >
            <Plus className="size-4" aria-hidden />
            {t('contentRules.new', 'New rule')}
          </GatedButton>
        }
      >
        <DataTable
          columns={columns}
          data={filtered}
          getRowId={(r) => r.id}
          isLoading={isLoading && !data}
          caption={t('contentRules.yours.title', 'Your rules')}
          // No rules yet: nothing to search, so no toolbar above the empty state.
          showToolbar={rules.length > 0}
          showSearch={false}
          search={{
            value: searchQuery,
            onChange: setSearchQuery,
            placeholder: t('contentRules.searchPlaceholder', 'Search rules…'),
            label: t('contentRules.searchLabel', 'Search your detection rules'),
          }}
          showColumnToggle={false}
          pinActions
          showPagination={filtered.length > 25}
          paginationNoun={t('contentRules.noun', 'rules')}
          isFiltered={query !== ''}
          onClearFilters={() => setSearchQuery('')}
          emptyState={{
            nothingYet: (
              <EmptyState
                icon={ScanSearch}
                title={t('contentRules.emptyTitle', 'No rules yet')}
                description={t(
                  'contentRules.emptyDescription',
                  'Platform rules already run on every scan. Add a rule to recognize a product of your own or a key format only your organization uses.'
                )}
              />
            ),
            noMatch: {
              title: t('contentRules.noMatch', 'No rules match this search'),
              hint: t('contentRules.noMatchHint', 'Try another name or clear the search.'),
            },
          }}
        />
      </SettingsSection>

      {canWrite && (
        <ContentRuleDialog
          open={!!editing}
          onOpenChange={(o) => !o && setEditing(null)}
          rule={editing === 'new' ? null : editing}
        />
      )}

      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={t('contentRules.deleteTitle', 'Delete the rule "{name}"?', {
          name: deleting ? nameOrUntitled(deleting.name, t, untitled) : '',
        })}
        desc={t(
          'contentRules.deleteDesc',
          'New scan results are no longer matched with it. What it already found stays.'
        )}
        confirmText={t('contentRules.deleteButton', 'Delete rule')}
        destructive
        handleConfirm={() => {
          const target = deleting
          setDeleting(null)
          if (!target) return
          deleteContentRule(target.id)
            .then(async () => {
              toast.success(t('contentRules.toast.deleted', 'Rule deleted'))
              await invalidateContentRules()
            })
            .catch((e: unknown) =>
              toast.error(
                getErrorMessage(
                  e,
                  t('contentRules.toast.deleteFailed', 'Could not delete the rule')
                )
              )
            )
        }}
      />
    </PageStack>
  )
}
