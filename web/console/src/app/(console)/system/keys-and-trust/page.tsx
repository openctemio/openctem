'use client'

import { useEffect, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { KeyRound, Lock } from 'lucide-react'
import { Main } from '@/components/layout'
import {
  DataTable,
  DetailField,
  DetailFieldGrid,
  DetailHeader,
  DetailSheet,
  EmptyState,
  PageHeader,
  PageStack,
  RelativeTime,
} from '@/features/shared'
import { BreakText } from '@/features/shared/components/break-text'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { ListCount, ListTitleRow } from '@/features/shared/components/list-title-row'
import { TonePill } from '@/features/shared/components/tone-pill'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { useKeyInventory } from '@console/features/admin-console/api/use-key-inventory'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'
import {
  STATUS_TONE,
  keyName,
  keyPurpose,
  kindLabel,
  neverRotateReason,
  sortEntries,
  sourceLabel,
  statusLabel,
} from '@console/features/admin-console/lib/key-inventory'
import { formatUtcTime } from '@console/features/admin-console/lib/format-utc'
import { type KeyInventoryEntry, adminHas } from '@console/features/admin-console/types'

/**
 * Settings > General > Keys and trust: the installation's keys, certificates and
 * signature roots, read-only (GET /admin/keys). What each is for, where it
 * comes from, its expiry and status; the detail overlay adds the public
 * identifiers and who follows it. Keys that are never rotated show a lock
 * and the reason. Rotate and revoke are not offered here yet.
 */
export default function KeysAndTrustPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const allowed = adminHas(me, 'platform.settings.read')
  const { data, error, isLoading, mutate } = useKeyInventory(allowed)
  const items = useMemo(() => sortEntries(data?.items ?? []), [data])
  const [openId, setOpenId] = useState<string | null>(null)
  const open = items.find((e) => e.id === openId) ?? null

  // A link that names an entry (#sensor_ca) opens it once the list is read.
  useEffect(() => {
    const id = window.location.hash.slice(1)
    if (id && items.some((e) => e.id === id)) setOpenId(id)
  }, [items])

  const columns = useMemo<ColumnDef<KeyInventoryEntry>[]>(
    () => [
      {
        id: 'name',
        accessorFn: (e) => keyName(t, e),
        header: t('admin.trust.col.key', 'Key'),
        meta: { kind: 'name', pin: 'start', label: t('admin.trust.col.key', 'Key') },
        cell: ({ row }) => {
          const e = row.original
          const name = keyName(t, e)
          return (
            <div className="flex min-w-0 items-center gap-2">
              {e.never_rotate && (
                <Lock
                  className="size-3.5 shrink-0 text-muted-foreground"
                  aria-label={t('admin.trust.neverRotate', 'Never rotated')}
                />
              )}
              <span className="min-w-0 truncate font-medium" title={name}>
                <BreakText>{name}</BreakText>
              </span>
            </div>
          )
        },
      },
      {
        id: 'status',
        accessorKey: 'status',
        header: t('admin.trust.col.status', 'Status'),
        meta: { kind: 'status', label: t('admin.trust.col.status', 'Status') },
        cell: ({ row }) => (
          <TonePill
            tone={row.original.configured ? STATUS_TONE[row.original.status] : 'muted'}
            state={row.original.status}
            label={
              row.original.configured
                ? statusLabel(t, row.original.status)
                : t('admin.trust.notSetUp', 'Not set up')
            }
          />
        ),
      },
      {
        id: 'source',
        accessorKey: 'source',
        header: t('admin.trust.col.source', 'Comes from'),
        meta: { kind: 'text', dropOrder: 2, label: t('admin.trust.col.source', 'Comes from') },
        cell: ({ row }) => (
          <span className="block whitespace-normal break-words">
            {sourceLabel(t, row.original.source)}
          </span>
        ),
      },
      {
        id: 'expires',
        accessorKey: 'expires_at',
        header: t('admin.trust.col.expires', 'Expires'),
        meta: {
          kind: 'date',
          cardFigure: true,
          label: t('admin.trust.col.expires', 'Expires'),
        },
        cell: ({ row }) =>
          row.original.expires_at ? (
            <RelativeTime date={row.original.expires_at} />
          ) : (
            <EmptyCell title={t('admin.trust.noExpiry', 'Does not expire')} />
          ),
      },
      {
        id: 'followers',
        accessorFn: (e) => e.followed_by?.sensors ?? -1,
        header: t('admin.trust.col.followers', 'Sensors'),
        meta: {
          kind: 'number',
          dropOrder: 1,
          label: t('admin.trust.col.followers', 'Sensors'),
        },
        cell: ({ row }) =>
          row.original.followed_by ? (
            <span className="tabular-nums">{formatNumber(row.original.followed_by.sensors)}</span>
          ) : (
            <EmptyCell title={t('admin.trust.noFollowers', 'Sensors do not use it')} />
          ),
      },
    ],
    [t]
  )

  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('admin.nav.keysAndTrust', 'Keys and certificates')}
          description={t(
            'admin.trust.description',
            'Every key, certificate and signature root of this installation: what it is for, where it comes from and when it expires. Only public facts are shown, never a key itself.'
          )}
        />
        {!allowed ? (
          <RoleRequiredNotice permission="platform.settings.read" variant="page" />
        ) : (
          <>
            <ListTitleRow
              title={t('admin.trust.listTitle', 'Keys and certificates')}
              count={
                <ListCount
                  total={items.length}
                  loading={!data}
                  failed={!!error && 'said-below'}
                  label={t(
                    'admin.trust.total',
                    '{count, plural, one {# entry} other {# entries}}',
                    { count: items.length }
                  )}
                />
              }
            />
            <DataTable
              columns={columns}
              data={items}
              caption={t('admin.nav.keysAndTrust', 'Keys and certificates')}
              getRowId={(e) => e.id}
              error={error}
              onRetry={() => void mutate()}
              errorTitle={t('admin.trust.errorTitle', 'the key inventory')}
              isLoading={isLoading && !data}
              searchPlaceholder={t('admin.trust.search', 'Search keys…')}
              showSelectionCount={false}
              mobileCards
              onRowClick={(e) => setOpenId(e.id)}
              paginationNoun={t('admin.trust.noun', 'entries')}
              emptyState={{
                nothingYet: (
                  <EmptyState icon={KeyRound} title={t('admin.trust.empty', 'No key reported')} />
                ),
              }}
            />
          </>
        )}
        <KeyDetailSheet entry={open} onClose={() => setOpenId(null)} />
      </PageStack>
    </Main>
  )
}

function DateValue({ iso }: { iso: string }) {
  return (
    <>
      <time dateTime={iso} className="tabular-nums">
        {formatUtcTime(iso)}
      </time>
      <RelativeTime date={iso} className="block text-cap text-muted-foreground" />
    </>
  )
}

/** One entry in full, as an overlay. Read-only: no action is offered yet. */
function KeyDetailSheet({
  entry,
  onClose,
}: {
  entry: KeyInventoryEntry | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  return (
    <DetailSheet
      open={entry !== null}
      onOpenChange={(o) => !o && onClose()}
      width="lg"
      header={
        <DetailHeader
          title={entry ? keyName(t, entry) : ''}
          badges={
            entry && (
              <TonePill
                tone={entry.configured ? STATUS_TONE[entry.status] : 'muted'}
                label={
                  entry.configured
                    ? statusLabel(t, entry.status)
                    : t('admin.trust.notSetUp', 'Not set up')
                }
              />
            )
          }
          meta={entry ? [kindLabel(t, entry.kind), sourceLabel(t, entry.source)] : []}
          onClose={onClose}
        />
      }
    >
      {entry && (
        <div className="space-y-5">
          <p className="text-body">{keyPurpose(t, entry)}</p>
          {entry.never_rotate && (
            <p className="flex items-start gap-2 text-body">
              <Lock className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
              <span>{neverRotateReason(t, entry)}</span>
            </p>
          )}
          <DetailFieldGrid>
            {entry.algorithm && (
              <DetailField label={t('admin.trust.field.algorithm', 'Algorithm')}>
                {entry.algorithm}
              </DetailField>
            )}
            {entry.setting && (
              <DetailField label={t('admin.trust.field.setting', 'Server setting')}>
                <code className="text-code [overflow-wrap:anywhere]">{entry.setting}</code>
              </DetailField>
            )}
            {entry.created_at && (
              <DetailField label={t('admin.trust.field.created', 'Created')}>
                <DateValue iso={entry.created_at} />
              </DetailField>
            )}
            <DetailField label={t('admin.trust.col.expires', 'Expires')}>
              {entry.expires_at ? (
                <DateValue iso={entry.expires_at} />
              ) : (
                <span>{t('admin.trust.noExpiry', 'Does not expire')}</span>
              )}
            </DetailField>
            {entry.count != null && (
              <DetailField label={t('admin.trust.field.count', 'How many')}>
                <span className="tabular-nums">{formatNumber(entry.count)}</span>
              </DetailField>
            )}
            {entry.followed_by && (
              <DetailField label={t('admin.trust.field.followedBy', 'Sensors that rely on it')}>
                <span>
                  {t(
                    'admin.trust.followers',
                    '{total, plural, one {# sensor} other {# sensors}}, {online} online',
                    {
                      total: entry.followed_by.sensors,
                      online: formatNumber(entry.followed_by.sensors_online),
                    }
                  )}
                </span>
              </DetailField>
            )}
            {entry.key_ids && entry.key_ids.length > 0 && (
              <DetailField label={t('admin.trust.field.keyIds', 'Key ids')} full>
                <ul className="space-y-1">
                  {entry.key_ids.map((id) => (
                    <li key={id}>
                      <code className="text-code [overflow-wrap:anywhere]">
                        <BreakText>{id}</BreakText>
                      </code>
                    </li>
                  ))}
                </ul>
              </DetailField>
            )}
            {entry.fingerprint && (
              <DetailField label={t('admin.trust.field.fingerprint', 'Fingerprint (SHA-256)')} full>
                <code className="text-code [overflow-wrap:anywhere]">
                  <BreakText>{entry.fingerprint}</BreakText>
                </code>
              </DetailField>
            )}
          </DetailFieldGrid>
        </div>
      )}
    </DetailSheet>
  )
}
