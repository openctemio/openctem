'use client'

/**
 * Settings > AI > Who can use AI (API docs: specs/ai-access-list.md): the
 * people and groups that can, with their AI role. Search, filters and pages
 * are the server's; several rows change together, also all that the search
 * finds. Nobody is on it until an owner or administrator chooses.
 */
import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Plus, UserCheck } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { ActionMenu } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { PersonPhoneCard } from '@/features/organization/components/person-phone-card'
import { DataTable, EmptyState, SettingsPage } from '@/features/shared'
import type { DataTableSelection } from '@/features/shared/components/data-table/data-table-selection'
import { DataTableRowActions } from '@/features/shared/components/data-table-row-actions'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { ToolbarSlot } from '@/features/shared/components/toolbar-slot'
import { StackedCell } from '@/features/shared/components/stacked-cell'
import { useListParams } from '@/hooks/use-list-params'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDate } from '@/lib/app-locale'
import { useCanMutate } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import {
  ACCESS_MAX,
  useAccessList,
  useChangeAccess,
  useRecentAIUsers,
  type AccessChange,
  type AccessEntry,
  type AIRole,
} from '../api/use-ai-access'
import { useWhoFacts, WhoIcon, whoName } from './access-who'
import { AddAccessDialog } from './add-access-dialog'
import { AI_ROLES, changedText, changedWho, roleLabel } from './role-text'

const FILTERS = { kind: '', role: '' }

/** What waits for a yes: a new role, or none, for one row or several. */
interface Pending {
  role: AIRole | 'none'
  who: AccessEntry | DataTableSelection<AccessEntry>
}

export function AIAccessPage() {
  const { t, locale } = useTranslation()
  const facts = useWhoFacts()
  const change = useChangeAccess()
  const canChange = useCanMutate('PATCH /api/v1/organization/settings/ai/access')
  const list = useListParams({ defaultPageSize: 50, filters: FILTERS })
  const search = useMemo(
    () => ({
      search: list.searchTerm || undefined,
      kind: list.filters.kind || undefined,
      role: list.filters.role || undefined,
    }),
    [list.searchTerm, list.filters.kind, list.filters.role]
  )
  const { data, error, isLoading, isValidating, mutate } = useAccessList({
    ...search,
    page: list.page,
    per_page: list.perPage,
  })
  const [adding, setAdding] = useState<'all' | 'recent' | null>(null)
  const [selected, setSelected] = useState<DataTableSelection<AccessEntry> | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)
  const [busy, setBusy] = useState(false)
  const [changes, setChanges] = useState(0)

  const total = data?.total ?? 0
  const filtered = !!(list.q.trim() || list.filters.kind || list.filters.role)
  const nobody = !!data && total === 0 && !filtered
  const recent = useRecentAIUsers(nobody && canChange)
  const usedLately = recent.data?.data.length ?? 0

  const apply = async (body: AccessChange, undo?: AccessChange) => {
    setBusy(true)
    try {
      const n = await change(body)
      toast.success(changedText(t, body, n), {
        action: undo && {
          label: t('aiAccess.undo', 'Undo'),
          onClick: () => void apply(undo),
        },
      })
      setPending(null)
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('aiAccess.changeFailed', 'Could not change who can use AI'))
      )
      setPending(null)
    } finally {
      // The table owns the ticks: what was changed, or has moved, is not kept.
      setChanges((n) => n + 1)
      setBusy(false)
    }
  }

  const changeOf = ({ role, who }: Pending): AccessChange => {
    if ('id' in who) return { role, entries: [{ kind: who.kind, id: who.id }] }
    if (who.kind === 'filter') return { role, matching: search, expected: who.total }
    return { role, entries: who.rows.map(({ kind, id }) => ({ kind, id })) }
  }
  const confirm = () => pending && apply(changeOf(pending))

  const roleSelect = (e: AccessEntry) =>
    canChange ? (
      <Select
        value={e.role}
        disabled={busy}
        onValueChange={(v) =>
          void apply(
            { role: v as AIRole, entries: [{ kind: e.kind, id: e.id }] },
            { role: e.role, entries: [{ kind: e.kind, id: e.id }] }
          )
        }
      >
        <SelectTrigger
          size="sm"
          aria-label={t('aiAccess.roleOf', 'AI role of {name}', { name: whoName(e) })}
        >
          {/* One width for every role, and its text at the first paint, when the table measures. */}
          <SelectValue>
            <ToolbarSlot options={AI_ROLES.map((r) => roleLabel(t, r))}>
              {roleLabel(t, e.role as AIRole)}
            </ToolbarSlot>
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {AI_ROLES.map((r) => (
            <SelectItem key={r} value={r}>
              {roleLabel(t, r)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    ) : (
      <span>{roleLabel(t, e.role as AIRole)}</span>
    )
  const menu = (e: AccessEntry) =>
    canChange ? (
      <DataTableRowActions
        title={whoName(e)}
        label={t('common.rowActions.actionsFor', 'Actions for {name}', { name: whoName(e) })}
        keepMenu
        actions={[
          {
            label: t('aiAccess.remove', 'Remove'),
            destructive: true,
            onClick: () => setPending({ role: 'none', who: e }),
          },
        ]}
      />
    ) : null

  const who = t('aiAccess.col.who', 'Person or group')
  const roleTitle = t('aiAccess.col.role', 'AI role')
  const addedBy = t('aiAccess.col.addedBy', 'Added by')
  const columns: ColumnDef<AccessEntry>[] = [
    {
      id: 'name',
      meta: { kind: 'name', pin: 'start', label: who },
      enableHiding: false,
      header: who,
      cell: ({ row }) => (
        <div className="flex min-w-0 items-center gap-3">
          <WhoIcon entry={row.original} />
          <StackedCell primary={whoName(row.original)} secondary={facts(row.original)} truncate />
        </div>
      ),
    },
    {
      id: 'role',
      meta: { kind: 'status-edit', label: roleTitle },
      header: roleTitle,
      cell: ({ row }) => roleSelect(row.original),
    },
    {
      id: 'added_by',
      meta: { kind: 'owner', label: addedBy, dropOrder: 1 },
      header: addedBy,
      cell: ({ row }) => (
        <StackedCell
          primary={
            toDisplayText(row.original.added_by ?? '', 100) || t('aiAccess.unknown', 'Unknown')
          }
          secondary={
            row.original.added_at ? formatDate(row.original.added_at, undefined, locale) : ''
          }
          truncate
        />
      ),
    },
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableHiding: false,
      cell: ({ row }) => menu(row.original),
    },
  ]

  const addButton = (
    <Button onClick={() => setAdding('all')}>
      <Plus aria-hidden />
      {t('aiAccess.add.title', 'Add people or groups')}
    </Button>
  )
  const count = !pending
    ? 0
    : 'id' in pending.who
      ? 1
      : pending.who.kind === 'filter'
        ? pending.who.total
        : pending.who.rows.length
  const one = pending && 'id' in pending.who ? pending.who : null
  const whom = pending ? changedWho(t, changeOf(pending), count) : ''

  return (
    <SettingsPage
      title={t('aiAccess.title', 'Who can use AI')}
      description={t('aiAccess.description', 'Only these people and groups can use AI.')}
      readOnly={!canChange}
      actions={canChange && !nobody ? addButton : undefined}
    >
      <DataTable
        columns={columns}
        data={data?.data ?? []}
        getRowId={(e) => `${e.kind}:${e.id}`}
        error={error}
        onRetry={() => void mutate()}
        errorTitle={t('aiAccess.subject', 'who can use AI')}
        isLoading={isLoading && !data}
        isRefreshing={isValidating && !!data}
        manualPagination
        rowCount={total}
        pagination={list.pagination}
        onPaginationChange={list.setPagination}
        defaultDensity="comfortable"
        pinActions
        showToolbar={!nobody}
        showSearch={false}
        search={{
          value: list.q,
          onChange: list.setSearch,
          placeholder: t('aiAccess.search', 'Search people and groups…'),
        }}
        toolbarStart={
          <>
            <FilterSelect
              label={t('aiAccess.filter.kind', 'Show')}
              value={list.filters.kind}
              onChange={(v) => list.setFilter('kind', v)}
              foldLabel
              options={[
                { value: 'person', label: t('aiAccess.filter.people', 'People') },
                { value: 'group', label: t('aiAccess.filter.groups', 'Groups') },
              ]}
            />
            <FilterSelect
              label={roleTitle}
              value={list.filters.role}
              onChange={(v) => list.setFilter('role', v)}
              foldLabel
              options={AI_ROLES.map((r) => ({ value: r, label: roleLabel(t, r) }))}
            />
          </>
        }
        isFiltered={filtered}
        onClearFilters={list.reset}
        resetSelectionKey={`${JSON.stringify(search)}:${changes}`}
        showSelectionCount={false}
        bulk={
          canChange
            ? {
                rowLabel: whoName,
                noun: (n) => t('aiAccess.selected', 'selected', { count: n }),
                matching: { total, max: ACCESS_MAX },
                onSelectionChange: setSelected,
                actions: (
                  <>
                    <ActionMenu
                      title={t('aiAccess.changeRole', 'Change AI role')}
                      label={t('aiAccess.changeRole', 'Change AI role')}
                      items={AI_ROLES.map((r) => ({
                        id: r,
                        label: roleLabel(t, r),
                        onSelect: () => selected && setPending({ role: r, who: selected }),
                      }))}
                      trigger={
                        <Button variant="ghost" size="sm">
                          {t('aiAccess.changeRole', 'Change AI role')}
                        </Button>
                      }
                    />
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => selected && setPending({ role: 'none', who: selected })}
                    >
                      {t('aiAccess.remove', 'Remove')}
                    </Button>
                  </>
                ),
              }
            : undefined
        }
        mobileRow={(e, selection) => (
          <div className="flex items-start">
            {selection.selectable && (
              <Checkbox
                className="ms-3 mt-3.5"
                checked={selection.selected}
                onCheckedChange={(v) => selection.onSelectedChange(v === true)}
                aria-label={t('common.table.selectRow', 'Select {name}', { name: whoName(e) })}
              />
            )}
            <div className="min-w-0 flex-1">
              <PersonPhoneCard
                title={whoName(e)}
                address={facts(e)}
                menu={menu(e)}
                facts={roleSelect(e)}
              />
            </div>
          </div>
        )}
        emptyState={{
          nothingYet: (
            <EmptyState
              icon={UserCheck}
              card={false}
              title={t('aiAccess.empty.title', 'Nobody can use AI yet')}
              description={
                usedLately > 0
                  ? t(
                      'aiAccess.empty.recent',
                      '{count} people used AI in the last 30 days. Choose who can go on. Work they gave waits until then.',
                      { count: usedLately }
                    )
                  : t(
                      'aiAccess.empty.hint',
                      'You decide who can, owners and administrators included.'
                    )
              }
              action={
                !canChange ? undefined : usedLately > 0 ? (
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    <Button onClick={() => setAdding('recent')}>
                      {t('aiAccess.empty.choose', 'Choose from these people')}
                    </Button>
                    <Button variant="outline" onClick={() => setAdding('all')}>
                      {t('aiAccess.empty.others', 'Add others')}
                    </Button>
                  </div>
                ) : (
                  addButton
                )
              }
            />
          ),
          noMatch: { title: t('aiAccess.noMatch', 'Nobody on the list matches.') },
        }}
      />

      <AddAccessDialog
        open={adding !== null}
        onOpenChange={(open) => !open && setAdding(null)}
        recent={adding === 'recent'}
      />
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(open) => !open && !busy && setPending(null)}
        isLoading={busy}
        destructive={pending?.role === 'none'}
        title={
          pending?.role === 'none'
            ? one
              ? t('aiAccess.confirm.removeOne', 'Remove {name}?', { name: whoName(one) })
              : t('aiAccess.confirm.removeMany', 'Remove {who} from the list?', { who: whom })
            : t('aiAccess.confirm.role', 'Change the AI role of {who}?', { who: whom })
        }
        desc={
          pending?.role === 'none'
            ? one?.through?.length
              ? t('aiAccess.confirm.stays', '{name} can still use AI through {groups}.', {
                  name: whoName(one),
                  groups: one.through.map((g) => toDisplayText(g.name, 100)).join(', '),
                })
              : t(
                  'aiAccess.confirm.removed',
                  'They can no longer use AI. Work that waits for them is taken back; answers stay. Who is also in a group on the list can go on.'
                )
            : t('aiAccess.confirm.becomes', 'The new role is: {role}.', {
                role: pending ? roleLabel(t, pending.role as AIRole) : '',
              })
        }
        confirmText={
          pending?.role === 'none'
            ? t('aiAccess.remove', 'Remove')
            : t('aiAccess.confirm.change', 'Change')
        }
        handleConfirm={confirm}
      />
    </SettingsPage>
  )
}
