'use client'

/**
 * Attack surface > Certificates: the tenant's certificate assets as one
 * table (issued to, fingerprint, issuer, validity, status, detected), with
 * the expired and expiring-soon counts above it and a CSV export. Rows come
 * from the data-scoped read-layer endpoint; every value is scan output and is
 * shown as text.
 */

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { ListCount } from '@/features/shared/components/list-title-row'
import { useCallback, useMemo, useState } from 'react'
import { AssetPeekLink } from '@/features/assets/components/asset-peek'
import type { ColumnDef } from '@tanstack/react-table'
import { Check, Copy, Download, ShieldX } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ToolbarAction } from '@/features/shared/components/toolbar-action'
import {
  DataTable,
  EmptyState,
  ErrorState,
  FilterSelect,
  MetricStrip,
  RelativeTime,
  StackedCell,
  TonePill,
  type MetricStripItem,
} from '@/features/shared'
import { PageLead } from '@/features/shared/components/page-lead'
import { formatNumber } from '@/lib/app-locale'
import { FilterChipsRow } from '@/features/shared/components/filter-chips-row'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import { useTranslation } from '@/context/i18n-provider'
import { useListParams } from '@/hooks/use-list-params'
import { downloadCsv } from '@/hooks/use-csv-export'
import { formatDateSafe } from '@/lib/format-date'
import { copyToClipboard } from '@/lib/clipboard'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  fetchAllCertificates,
  useCertificateStats,
  useCertificates,
} from '../hooks/use-certificates'
import {
  CERTIFICATE_STATUSES,
  STATUS_LABEL,
  STATUS_TONE,
  certificatesCsv,
  isCertificateStatus,
  type CertificateFilters,
  type CertificateRow,
  type CertificateStatus,
} from '../lib/certificates'

const PAGE_SIZES = [25, 50, 100]

/** The full sha256 fingerprint, shortened for the cell and copyable. */
export function CopyableFingerprint({ value }: { value: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  if (!value) return <EmptyCell />
  const copy = async () => {
    if (await copyToClipboard(value)) {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } else {
      toast.error(t('attackSurface.certificates.copyFailed', 'Could not copy the fingerprint'))
    }
  }
  return (
    <span className="inline-flex items-center gap-1">
      <code className="font-mono text-xs" title={value}>
        {value.length > 20 ? `${value.slice(0, 16)}…` : value}
      </code>
      <Button
        type="button"
        variant="ghost"
        size="icon"

        aria-label={t('attackSurface.certificates.copyFingerprint', 'Copy fingerprint')}
        onClick={copy}
      >
        {copied ? (
          <Check className="h-3.5 w-3.5" aria-hidden />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden />
        )}
      </Button>
    </span>
  )
}

/** The status of one certificate: tone icon plus text, never colour alone. */
export function CertificateStatusPill({
  row,
  compact = false,
}: {
  row: CertificateRow
  /**
   * A table row: the status only, its "in N days" / "N days ago" in the
   * tooltip, so the cell keeps the row height (two lines with the date).
   */
  compact?: boolean
}) {
  const { t } = useTranslation()
  const days = row.days_to_expiry
  let detail: string | undefined
  if (row.status === 'expiring_soon' && days !== undefined) {
    detail = t('attackSurface.certificates.inDays', 'in {count} days', { count: Math.max(days, 0) })
  } else if (row.status === 'expired' && days !== undefined) {
    detail = t('attackSurface.certificates.daysAgo', '{count} days ago', { count: Math.abs(days) })
  }
  const pill = (
    <TonePill
      tone={STATUS_TONE[row.status]}
      state={row.status}
      label={t(`attackSurface.certificates.status.${row.status}`, STATUS_LABEL[row.status])}
      detail={compact ? undefined : detail}
    />
  )
  if (!compact || !detail) return pill
  return (
    <span title={detail} className="inline-flex">
      {pill}
      <span className="sr-only">{detail}</span>
    </span>
  )
}

/**
 * A certificate on a phone. Fixed slots, one fact per line: the subject (the
 * asset link), its kind, the issuer, the expiry date with its status, and the
 * fingerprint with its copy button.
 */
export function CertificatePhoneCard({ row }: { row: CertificateRow }) {
  const { t } = useTranslation()
  const kind = row.is_self_signed
    ? t('attackSurface.certificates.selfSigned', 'Self-signed')
    : row.is_wildcard
      ? t('attackSurface.certificates.wildcard', 'Wildcard')
      : undefined
  const issuer = [row.issuer_cn, row.issuer_org].filter(Boolean).join(', ') || '-'
  return (
    <div data-slot="certificate-card" className="min-w-0 space-y-1 px-3 py-3">
      <div className="break-words font-medium">
        <AssetPeekLink assetId={row.asset_id}>{row.subject_cn || row.name}</AssetPeekLink>
      </div>
      {kind && <p className="text-meta">{kind}</p>}
      <p className="text-meta break-words">
        {t('attackSurface.certificates.card.issuer', 'Issuer {issuer}', { issuer })}
      </p>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <span className="text-meta">
          {t('attackSurface.certificates.card.expires', 'Expires on {date}', {
            date: formatDateSafe(row.not_after),
          })}
        </span>
        <CertificateStatusPill row={row} />
      </div>
      <CopyableFingerprint value={row.fingerprint_sha256} />
    </div>
  )
}

/**
 * The order columns drop in when the frame cannot hold every column (the
 * table is content-sized: 1 drops first). Issued to, Issuer and Expires on
 * always stay.
 */
export const CERTIFICATE_DROP_ORDER = { detected: 1, fingerprint: 2, issuedOn: 3 } as const

function useColumns(): ColumnDef<CertificateRow>[] {
  const { t } = useTranslation()
  return useMemo<ColumnDef<CertificateRow>[]>(
    () => [
      {
        id: 'subject_cn',
        meta: { kind: 'name' },
        header: t('attackSurface.certificates.col.issuedTo', 'Issued to'),
        enableSorting: false,
        cell: ({ row }) => (
          <StackedCell
            truncate
            primary={
              <AssetPeekLink assetId={row.original.asset_id} className="font-medium">
                {row.original.subject_cn || row.original.name}
              </AssetPeekLink>
            }
            secondary={
              row.original.is_self_signed
                ? t('attackSurface.certificates.selfSigned', 'Self-signed')
                : row.original.is_wildcard
                  ? t('attackSurface.certificates.wildcard', 'Wildcard')
                  : undefined
            }
          />
        ),
      },
      {
        id: 'fingerprint',
        meta: { kind: 'id', dropOrder: CERTIFICATE_DROP_ORDER.fingerprint },
        header: t('attackSurface.certificates.col.fingerprint', 'Fingerprint (SHA-256)'),
        enableSorting: false,
        cell: ({ row }) => <CopyableFingerprint value={row.original.fingerprint_sha256} />,
      },
      {
        id: 'issuer',
        meta: { kind: 'text' },
        header: t('attackSurface.certificates.col.issuer', 'Issuer'),
        enableSorting: false,
        cell: ({ row }) => (
          <StackedCell
            truncate
            primary={row.original.issuer_cn || '-'}
            secondary={row.original.issuer_org || undefined}
          />
        ),
      },
      {
        id: 'not_before',
        meta: { kind: 'date', dropOrder: CERTIFICATE_DROP_ORDER.issuedOn },
        header: t('attackSurface.certificates.col.issuedOn', 'Issued on'),
        enableSorting: false,
        cell: ({ row }) => formatDateSafe(row.original.not_before),
      },
      {
        id: 'not_after',
        meta: { kind: 'date' },
        header: t('attackSurface.certificates.col.expiresOn', 'Expires on'),
        enableSorting: false,
        cell: ({ row }) => (
          <div className="flex flex-col items-end gap-0.5">
            <span>{formatDateSafe(row.original.not_after)}</span>
            <CertificateStatusPill row={row.original} compact />
          </div>
        ),
      },
      {
        id: 'first_seen',
        meta: { kind: 'datetime-recent', dropOrder: CERTIFICATE_DROP_ORDER.detected },
        header: t('attackSurface.certificates.col.detected', 'Detected'),
        enableSorting: false,
        cell: ({ row }) => <RelativeTime date={row.original.first_seen} past />,
      },
    ],
    [t]
  )
}

export function EASMCertificates() {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.AssetsRead)
  const {
    q,
    searchTerm,
    setSearch,
    filters: urlFilters,
    setFilter,
    pagination,
    setPagination,
  } = useListParams({
    pageSizes: PAGE_SIZES,
    filters: { status: '' },
  })
  const statusParam = urlFilters.status
  const status: CertificateStatus | undefined = isCertificateStatus(statusParam)
    ? statusParam
    : undefined
  const filters: CertificateFilters = useMemo(
    () => ({ q: searchTerm, status }),
    [searchTerm, status]
  )
  const list = useCertificates(filters, {
    page: pagination.pageIndex + 1,
    perPage: pagination.pageSize,
  })
  const stats = useCertificateStats(filters)
  const columns = useColumns()
  const [exporting, setExporting] = useState(false)

  const statusLabel = useCallback(
    (s: CertificateStatus) => t(`attackSurface.certificates.status.${s}`, STATUS_LABEL[s]),
    [t]
  )
  const pickStatus = useCallback(
    (s: CertificateStatus | '') => {
      setFilter('status', s)
    },
    [setFilter]
  )

  const exportCsv = async () => {
    setExporting(true)
    try {
      const rows = await fetchAllCertificates(filters)
      downloadCsv(
        certificatesCsv(
          rows,
          [
            t('attackSurface.certificates.col.issuedTo', 'Issued to'),
            t('attackSurface.certificates.col.fingerprint', 'Fingerprint (SHA-256)'),
            t('attackSurface.certificates.csv.issuerCn', 'Issuer CN'),
            t('attackSurface.certificates.csv.issuerOrg', 'Issuer organization'),
            t('attackSurface.certificates.col.issuedOn', 'Issued on'),
            t('attackSurface.certificates.col.expiresOn', 'Expires on'),
            t('attackSurface.certificates.csv.status', 'Status'),
            t('attackSurface.certificates.csv.firstSeen', 'First detected'),
            t('attackSurface.certificates.csv.lastSeen', 'Last seen'),
          ],
          statusLabel
        ),
        'certificates.csv'
      )
    } catch {
      toast.error(t('attackSurface.certificates.exportFailed', 'Could not export. Try again.'))
    } finally {
      setExporting(false)
    }
  }

  if (!canRead) {
    return (
      <EmptyState
        icon={ShieldX}
        title={t('attackSurface.certificates.noAccess.title', 'Access denied')}
        description={t(
          'attackSurface.certificates.noAccess.description',
          "You don't have permission to view assets. Ask your administrator for access."
        )}
      />
    )
  }

  const s = stats.data
  const metrics: MetricStripItem[] = [
    {
      key: 'total',
      label: t('attackSurface.certificates.metric.total', 'Certificates'),
      value: s?.total ?? 0,
      active: !status,
      isDefault: true,
      onClick: () => pickStatus(''),
    },
    {
      key: 'expired',
      label: t('attackSurface.certificates.metric.expired', 'Expired'),
      value: s?.expired ?? 0,
      tone: 'danger',
      active: status === 'expired',
      onClick: () => pickStatus(status === 'expired' ? '' : 'expired'),
    },
    {
      key: 'expiring_soon',
      label: t('attackSurface.certificates.metric.soon', 'Expiring in 30 days'),
      value: s?.expiring_soon ?? 0,
      tone: 'warning',
      active: status === 'expiring_soon',
      onClick: () => pickStatus(status === 'expiring_soon' ? '' : 'expiring_soon'),
    },
  ]

  const chips = status
    ? [
        <RemovableFilterChip
          key="status"
          text={t('attackSurface.certificates.chip.status', 'Status is {status}', {
            status: statusLabel(status),
          })}
          onRemove={() => pickStatus('')}
          removeLabel={t('attackSurface.certificates.chip.remove', 'Remove filter {filter}', {
            filter: statusLabel(status),
          })}
        />,
      ]
    : []

  return (
    <>
      <PageLead
        title={t('attackSurface.tab.certificates', 'Certificates')}
        count={
          <ListCount
            failed={!!list.error && 'said-below'}
            total={list.total}
            loading={list.isLoading && list.rows.length === 0}
            label={t('attackSurface.certificates.count', '{count} certificates', {
              count: list.total,
            })}
          />
        }
        state={
          s && list.total > 0
            ? t('attackSurface.lead.expiring', '{n} expire within 30 days', {
                n: formatNumber(s.expiring_soon ?? 0),
              })
            : undefined
        }
        help={t(
          'attackSurface.certificates.pageDescription',
          'The TLS certificates found on your external assets: who they were issued to, who issued them, and when they expire.'
        )}
      />
      <DataTable
        columns={columns}
        // Widths follow the header and the rows on screen (column-sizing.ts):
        // one row height, no column wider than what it holds.
        data={list.rows}
        getRowId={(c) => c.asset_id}
        showSearch={false}
        search={{
          value: q,
          onChange: setSearch,
          placeholder: t(
            'attackSurface.certificates.search',
            'Search subject, issuer or fingerprint…'
          ),
        }}
        showColumnToggle={false}
        figures={
          <MetricStrip
            loading={stats.isLoading && !s}
            error={stats.error && !s ? stats.error : undefined}
            items={metrics}
            listFirst
          />
        }
        mobileRow={(row) => <CertificatePhoneCard row={row} />}
        toolbarStart={
          <FilterSelect<CertificateStatus>
            label={t('attackSurface.certificates.filter.status', 'Status')}
            value={status ?? ''}
            options={CERTIFICATE_STATUSES.map((v) => ({ value: v, label: statusLabel(v) }))}
            onChange={(v) => pickStatus(v)}
          />
        }
        toolbarEnd={
          <ToolbarAction
            icon={Download}
            label={t('attackSurface.certificates.export', 'Export CSV')}
            onClick={exportCsv}
            disabled={exporting}
          />
        }
        toolbarBelow={
          chips.length > 0 ? (
            <FilterChipsRow
              label={t('attackSurface.certificates.activeFilters', 'Active filters')}
              chips={chips}
            />
          ) : undefined
        }
        isLoading={list.isLoading && list.rows.length === 0}
        errorState={
          list.error && !list.isLoading ? (
            <ErrorState
              title={t('attackSurface.certificates.error', 'certificates')}
              error={list.error}
              onRetry={() => list.mutate()}
            />
          ) : undefined
        }
        manualPagination
        rowCount={list.total}
        pagination={pagination}
        onPaginationChange={setPagination}
        pageSizeOptions={PAGE_SIZES}
        emptyMessage={t('attackSurface.certificates.empty.title', 'No certificates yet')}
        emptyDescription={t(
          'attackSurface.certificates.empty.description',
          'Certificates appear here once a scan of your external assets reads their TLS certificates.'
        )}
      />
    </>
  )
}
