'use client'

import { permissionName } from '@/lib/permissions/permission-name'
import { nameOrUntitled } from '@/lib/display-name'
import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { ListPlus, Pencil, Plus, Trash2 } from 'lucide-react'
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
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, usePermissions } from '@/lib/permissions'

import {
  deleteWordlist,
  invalidateWordlists,
  updateWordlist,
  useWordlists,
} from '../api/use-wordlists'
import type { Wordlist } from '../types'
import { WordlistDialog } from './wordlist-dialog'
import { WordlistPreviewCard } from './wordlist-preview'
import { formatNumber } from '@/lib/app-locale'

/** Settings, Scanning, Wordlists. Reading needs scans:content:read, changes scans:content:write. */
export function WordlistsPanel() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canRead = can(Permission.ContentPacksRead)
  const canWrite = can(Permission.ContentPacksWrite)
  const { data, error, isLoading, mutate } = useWordlists(canRead)
  const [editing, setEditing] = useState<Wordlist | 'new' | null>(null)
  const [deleting, setDeleting] = useState<Wordlist | null>(null)
  const [toggling, setToggling] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const lists = useMemo(() => data?.items ?? [], [data])
  const query = searchQuery.trim().toLowerCase()
  const filtered = useMemo(
    () =>
      query
        ? lists.filter((w) => [w.name, w.description].some((v) => v?.toLowerCase().includes(query)))
        : lists,
    [lists, query]
  )
  const atLimit = !!data && lists.length >= data.limit
  const noWrite = t(
    'wordlists.noWrite',
    'You need the “{permission}” permission to change wordlists',
    { permission: permissionName('scans:content:write', t) }
  )
  const untitled = t('wordlists.untitled', 'Untitled list')

  if (error) {
    return (
      <ErrorState
        title={t('wordlists.title', 'Wordlists')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  async function toggle(w: Wordlist, enabled: boolean) {
    setToggling(w.id)
    try {
      await updateWordlist(w.id, { enabled })
      await invalidateWordlists()
    } catch (e) {
      toast.error(getErrorMessage(e, t('wordlists.toast.saveFailed', 'Could not save the list')))
    } finally {
      setToggling(null)
    }
  }

  // Edit and Delete stay in the menu for a reader without the write
  // permission, disabled with the reason (as the buttons were before).
  const rowMenu = (w: Wordlist) => {
    const name = nameOrUntitled(w.name, t, untitled)
    const actions: RowAction[] = [
      {
        label: t('wordlists.edit', 'Edit'),
        icon: Pencil,
        disabled: !canWrite,
        disabledReason: canWrite ? undefined : noWrite,
        onClick: () => setEditing(w),
      },
      {
        label: t('wordlists.delete', 'Delete'),
        icon: Trash2,
        destructive: true,
        separatorBefore: true,
        disabled: !canWrite,
        disabledReason: canWrite ? undefined : noWrite,
        onClick: () => setDeleting(w),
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

  const nameLabel = t('wordlists.col.name', 'Name')
  const labelsLabel = t('wordlists.col.labels', 'Labels')
  const versionLabel = t('wordlists.col.version', 'Version')
  const updatedLabel = t('wordlists.col.updated', 'Updated')
  const enabledLabel = t('wordlists.col.enabled', 'In use')
  const columns: ColumnDef<Wordlist>[] = [
    {
      accessorKey: 'name',
      meta: { kind: 'name', label: nameLabel },
      enableHiding: false,
      header: ({ column }) => <DataTableColumnHeader column={column} title={nameLabel} />,
      cell: ({ row }) => (
        <StackedCell
          truncate
          primary={row.original.name}
          secondary={row.original.description}
          fallback={untitled}
        />
      ),
    },
    {
      accessorKey: 'lines',
      meta: { kind: 'number', label: labelsLabel },
      header: ({ column }) => <DataTableColumnHeader column={column} title={labelsLabel} />,
      cell: ({ row }) => <span className="tabular-nums">{formatNumber(row.original.lines)}</span>,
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
          aria-label={t('wordlists.toggleNamed', 'Use {name} in discovery', {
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

  return (
    <PageStack data-testid="wordlists-panel">
      <SettingsSection
        framed
        id="wordlists-yours"
        rows="table"
        title={t('wordlists.yours.title', 'Your lists')}
        description={t(
          'wordlists.yours.description',
          'Every enabled list is tried under each of your domains, after the words learned from your own names and before the platform list.'
        )}
        actions={
          <GatedButton
            allowed={canWrite && !atLimit}
            reason={
              canWrite
                ? t('wordlists.atLimit', 'An organization has at most {count} lists', {
                    count: data?.limit ?? 0,
                  })
                : noWrite
            }
            size="sm"
            onClick={() => setEditing('new')}
          >
            <Plus className="size-4" aria-hidden />
            {t('wordlists.new', 'New list')}
          </GatedButton>
        }
      >
        <DataTable
          columns={columns}
          data={filtered}
          getRowId={(w) => w.id}
          isLoading={isLoading && !data}
          caption={t('wordlists.yours.title', 'Your lists')}
          // No lists yet: nothing to search, so no toolbar above the empty state.
          showToolbar={lists.length > 0}
          showSearch={false}
          search={{
            value: searchQuery,
            onChange: setSearchQuery,
            placeholder: t('wordlists.searchPlaceholder', 'Search lists…'),
            label: t('wordlists.searchLabel', 'Search wordlists'),
          }}
          showColumnToggle={false}
          pinActions
          showPagination={filtered.length > 25}
          paginationNoun={t('wordlists.noun', 'lists')}
          isFiltered={query !== ''}
          onClearFilters={() => setSearchQuery('')}
          emptyState={{
            nothingYet: (
              <EmptyState
                icon={ListPlus}
                title={t('wordlists.emptyTitle', 'No lists yet')}
                description={t(
                  'wordlists.emptyDescription',
                  'Add the words your host names use, such as branch codes, product names or local words. Discovery already uses a platform list and the words learned from your names.'
                )}
              />
            ),
            noMatch: {
              title: t('wordlists.noMatch', 'No lists match this search'),
              hint: t('wordlists.noMatchHint', 'Try another name or clear the search.'),
            },
          }}
        />
      </SettingsSection>

      <WordlistPreviewCard />

      {canWrite && (
        <WordlistDialog
          open={!!editing}
          onOpenChange={(o) => !o && setEditing(null)}
          wordlist={editing === 'new' ? null : editing}
        />
      )}

      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={t('wordlists.deleteTitle', 'Delete the list "{name}"?', {
          name: deleting ? nameOrUntitled(deleting.name, t, untitled) : '',
        })}
        desc={t(
          'wordlists.deleteDesc',
          'Discovery runs stop using its labels. Runs that already used it keep their record.'
        )}
        confirmText={t('wordlists.deleteButton', 'Delete list')}
        destructive
        handleConfirm={() => {
          const target = deleting
          setDeleting(null)
          if (!target) return
          deleteWordlist(target.id)
            .then(async () => {
              toast.success(t('wordlists.toast.deleted', 'List deleted'))
              await invalidateWordlists()
            })
            .catch((e: unknown) =>
              toast.error(
                getErrorMessage(e, t('wordlists.toast.deleteFailed', 'Could not delete the list'))
              )
            )
        }}
      />
    </PageStack>
  )
}
