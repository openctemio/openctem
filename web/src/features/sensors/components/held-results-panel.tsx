'use client'

/**
 * Sensors > Held results (api RFC-040 §5.3): reports a sensor sent without a
 * job, held back by the result policy until a person accepts or discards
 * them. The API needs sensors:write for every call here, because the preview
 * carries raw asset values and finding titles; the tab is hidden without it.
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { toast } from 'sonner'

import Link from '@/components/link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  DetailField,
  DetailFieldGrid,
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  RelativeTime,
  StackedCell,
} from '@/features/shared'
import { BreakText } from '@/features/shared/components/break-text'
import { EmptyState } from '@/features/shared/components/empty-state'
import { StatusChip } from '@/features/shared/components/status-chip'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  acceptHeldResult,
  discardHeldResult,
  useHeldResult,
  useHeldResults,
  type HeldResult,
  type HeldResultStatus,
} from '@/lib/api/sensor-result-hooks'
import { Permission, useHasPermission } from '@/lib/permissions'

import { ToggleChip } from './toggle-chip'

const PER_PAGE = 25

/** The number of reports waiting for review: the tab's count. */
export function useHeldResultCount(enabled: boolean): number | undefined {
  const { data } = useHeldResults({ status: 'pending', per_page: 1 }, enabled)
  return data?.total
}

function contentText(r: HeldResult, t: ReturnType<typeof useTranslation>['t']) {
  return t('sensors.held.content', undefined, {
    assets: r.assets_count,
    findings: r.findings_count,
  })
}

export function HeldResultsPanel() {
  const { t } = useTranslation()
  const canWrite = useHasPermission(Permission.SensorsWrite)
  const [status, setStatus] = useState<HeldResultStatus | undefined>('pending')
  const [page, setPage] = useState(0)
  const [openId, setOpenId] = useState<string | null>(null)
  const { data, error, isLoading, mutate } = useHeldResults(
    { status, page: page + 1, per_page: PER_PAGE },
    canWrite
  )

  const columns = useMemo<ColumnDef<HeldResult>[]>(
    () => [
      {
        id: 'sensor',
        meta: { kind: 'name' },
        header: t('sensors.held.col.sensor'),
        cell: ({ row }) => (
          <StackedCell
            primary={row.original.sensor_name || row.original.sensor_id}
            secondary={row.original.tool_name || undefined}
          />
        ),
      },
      {
        id: 'content',
        meta: { kind: 'text' },
        header: t('sensors.held.col.content'),
        cell: ({ row }) => <span className="text-sm">{contentText(row.original, t)}</span>,
      },
      {
        id: 'received',
        meta: { kind: 'datetime-recent' },
        header: t('sensors.held.col.received'),
        cell: ({ row }) => <RelativeTime date={row.original.created_at} past />,
      },
      {
        id: 'status',
        meta: { kind: 'status' },
        header: t('sensors.held.col.status'),
        cell: ({ row }) => <StatusChip domain="heldResult" value={row.original.status} />,
      },
    ],
    [t]
  )

  if (!canWrite) return null

  const pick = (next: HeldResultStatus | undefined) => {
    setStatus(next)
    setPage(0)
  }

  return (
    <>
      <DataTable
        columns={columns}
        data={data?.data ?? []}
        getRowId={(r) => r.id}
        isLoading={isLoading && !data}
        error={error ?? undefined}
        onRetry={() => void mutate()}
        errorTitle={t('sensors.held.errorTitle')}
        showSearch={false}
        showColumnToggle={false}
        showSelectionCount={false}
        mobileCards
        manualPagination
        pageCount={data?.total_pages ?? 0}
        rowCount={data?.total}
        pagination={{ pageIndex: page, pageSize: PER_PAGE }}
        onPaginationChange={(p) => setPage(p.pageIndex)}
        onRowClick={(r) => setOpenId(r.id)}
        toolbarStart={
          <div className="flex flex-wrap items-center gap-2">
            <ToggleChip pressed={status === 'pending'} onToggle={() => pick('pending')}>
              {t('sensors.held.filter.pending')}
            </ToggleChip>
            <ToggleChip pressed={status === undefined} onToggle={() => pick(undefined)}>
              {t('sensors.held.filter.all')}
            </ToggleChip>
          </div>
        }
        toolbarEnd={
          <Link
            href="/settings/scanning/sensor-safety#sensor-results"
            className="text-sm underline underline-offset-2"
          >
            {t('sensors.held.policyLink')}
          </Link>
        }
        emptyMessage={
          status === 'pending' ? t('sensors.held.emptyPending') : t('sensors.held.empty')
        }
        emptyDescription={t('sensors.held.emptyHint')}
      />
      <HeldResultSheet
        id={openId}
        onClose={() => setOpenId(null)}
        onChanged={() => void mutate()}
      />
    </>
  )
}

/** One held report: what it would write, and Accept or Discard while it waits. */
export function HeldResultSheet({
  id,
  onClose,
  onChanged,
}: {
  id: string | null
  onClose: () => void
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const { data, error, mutate } = useHeldResult(id)
  const [busy, setBusy] = useState<'accept' | 'discard' | null>(null)
  const [askDiscard, setAskDiscard] = useState(false)
  const item = data && data.id === id ? data : undefined
  const pending = item?.status === 'pending'
  // An accept that stored the report, or may have, did not close the item.
  const stored = !!item && item.applied !== 'no'

  const accept = async () => {
    if (!item) return
    setBusy('accept')
    try {
      const res = await acceptHeldResult(item.id)
      toast.success(
        t('sensors.held.accepted', undefined, {
          assets: res.assets_created + res.assets_updated,
          findings: res.findings_created + res.findings_updated,
        })
      )
      await mutate()
      onChanged()
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.held.acceptError')))
      // The report may be stored although the item could not be closed.
      await mutate()
    } finally {
      setBusy(null)
    }
  }

  const discard = async () => {
    if (!item) return
    setBusy('discard')
    try {
      await discardHeldResult(item.id)
      toast.success(t(stored ? 'sensors.held.closed' : 'sensors.held.discarded'))
      setAskDiscard(false)
      await mutate()
      onChanged()
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.held.discardError')))
    } finally {
      setBusy(null)
    }
  }

  const preview = item?.preview
  return (
    <>
      <DetailSheet
        open={!!id}
        onOpenChange={(open) => !open && onClose()}
        header={
          <DetailHeader
            title={item ? item.sensor_name || item.sensor_id : t('sensors.held.title')}
            badges={item && <StatusChip domain="heldResult" value={item.status} />}
            meta={item ? [item.tool_name, contentText(item, t)].filter(Boolean) : []}
            actions={
              pending && (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy !== null}
                    onClick={() => setAskDiscard(true)}
                  >
                    {t('sensors.held.discard')}
                  </Button>
                  <Button size="sm" disabled={busy !== null} onClick={() => void accept()}>
                    {t('sensors.held.accept')}
                  </Button>
                </>
              )
            }
            onClose={onClose}
          />
        }
      >
        {error ? (
          <p className="text-sm text-destructive">
            {getErrorMessage(error, t('sensors.held.errorTitle'))}
          </p>
        ) : !item ? null : (
          <DetailSections>
            <DetailSection title={t('sensors.held.about')}>
              <DetailFieldGrid>
                <DetailField label={t('sensors.held.col.received')}>
                  <RelativeTime date={item.created_at} past />
                </DetailField>
                <DetailField label={t('sensors.held.why')}>
                  {t('sensors.held.whyNoJob')}
                </DetailField>
                {stored && item.status !== 'accepted' && (
                  <DetailField label={t('sensors.held.stored')}>
                    {t(`sensors.held.stored.${item.applied}`)}
                    {pending && (
                      <span className="block text-muted-foreground">
                        {t('sensors.held.storedHint')}
                      </span>
                    )}
                  </DetailField>
                )}
                {item.reviewed_at && (
                  <DetailField label={t('sensors.held.reviewed')}>
                    <RelativeTime date={item.reviewed_at} past />
                  </DetailField>
                )}
              </DetailFieldGrid>
            </DetailSection>
            {preview && (
              <>
                <DetailSection title={t('sensors.held.assets')}>
                  {preview.assets.length === 0 ? (
                    <EmptyState card={false} title={t('sensors.held.none')} />
                  ) : (
                    <ul className="space-y-1 text-sm">
                      {preview.assets.map((a) => (
                        <li key={a.ref || a.value} className="flex min-w-0 gap-2">
                          <span className="shrink-0 text-muted-foreground">{a.type}</span>
                          <span className="min-w-0 font-mono [overflow-wrap:anywhere]">
                            <BreakText>{a.value}</BreakText>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {preview.assets_omitted > 0 && (
                    <p className="mt-2 text-sm text-muted-foreground">
                      {t('sensors.held.more', undefined, { count: preview.assets_omitted })}
                    </p>
                  )}
                </DetailSection>
                <DetailSection title={t('sensors.held.findings')}>
                  {preview.findings.length === 0 ? (
                    <EmptyState card={false} title={t('sensors.held.none')} />
                  ) : (
                    <ul className="space-y-1 text-sm">
                      {preview.findings.map((f, i) => (
                        <li
                          key={`${f.rule_id ?? ''}-${i}`}
                          className="flex min-w-0 items-start gap-2"
                        >
                          <SeverityBadge severity={f.severity} />
                          <span className="min-w-0 break-words">{f.title}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {preview.findings_omitted > 0 && (
                    <p className="mt-2 text-sm text-muted-foreground">
                      {t('sensors.held.more', undefined, { count: preview.findings_omitted })}
                    </p>
                  )}
                </DetailSection>
              </>
            )}
          </DetailSections>
        )}
      </DetailSheet>
      <ConfirmDialog
        open={askDiscard}
        onOpenChange={setAskDiscard}
        destructive
        title={t('sensors.held.discardTitle')}
        desc={t(stored ? `sensors.held.discardDesc.${item.applied}` : 'sensors.held.discardDesc')}
        confirmText={t('sensors.held.discard')}
        isLoading={busy === 'discard'}
        handleConfirm={() => void discard()}
      />
    </>
  )
}
