'use client'

import { EmptyCell } from '@/features/shared/components/empty-cell'
import type { ColumnDef } from '@tanstack/react-table'

import { SeverityBadge } from '@/components/ui/severity-badge'
import type { DataTableColumnMeta } from '@/features/shared/components/data-table/column-meta'
import { TonePill } from '@/features/shared/components/tone-pill'
import { CellText } from '@/features/shared/components/cell-text'
import { ApprovalFindingLink } from '@/features/findings/components/approval-finding-link'
import { useTranslation } from '@/context/i18n-provider'
import { formatLocalized, formatRelative } from '@/lib/format-date'
import { toDisplayText } from '@/lib/untrusted-text'

import type { ClosureEvidence as Evidence } from '../types'
import { closureScanId, closureTool, METHOD_LABEL } from './closure-evidence'

/** What both closure lists show of a row. */
export interface ClosureRow {
  finding_id: string
  finding_title: string
  severity: string
  asset_name?: string
  evidence: Evidence
}

type Translate = ReturnType<typeof useTranslation>['t']

const meta = (m: DataTableColumnMeta) => m

/** How the platform knows: the method, and Held when a mass vanish held the close. */
export function ClosureMethod({ method, evidence }: { method: string; evidence: Evidence }) {
  const { t } = useTranslation()
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1">
      {/* A sentence, not a name: it wraps in a narrow column rather than
          end in an ellipsis ("Đã báo sửa, lượt quét xác nhậ…"). */}
      <CellText>
        {t(`findings.closureReview.method.${method}`, METHOD_LABEL[method] ?? method)}
      </CellText>
      {evidence.held === true && (
        <TonePill
          tone="warning"
          label={t('findings.closureReview.held', 'Held for review')}
          title={t(
            'findings.closureReview.heldHint',
            'Many findings vanished in one scan, so nothing closed automatically.'
          )}
        />
      )}
    </span>
  )
}

/** A relative time with the absolute one on hover; a dash without a value. */
export function ClosureTime({ value }: { value?: string }) {
  const { locale } = useTranslation()
  if (!value) return <EmptyCell />
  return (
    <time
      dateTime={value}
      title={formatLocalized(value, locale, { time: true })}
      className="whitespace-nowrap text-muted-foreground"
    >
      {formatRelative(value, '-', locale)}
    </time>
  )
}

/**
 * The columns both lists share, in order: the finding (frozen at the start),
 * its severity, its asset, then how the close is proven. `method`, `at` and
 * `atLabel` differ between a proposal and a close already made.
 */
export function closureColumns<T extends ClosureRow>(
  t: Translate,
  opts: {
    method: (row: T) => string
    at: (row: T) => string | undefined
    methodLabel: string
    atLabel: string
    /** Drop the time column below this frame width (a list with more columns). */
    atDropOrder?: number
  }
): ColumnDef<T>[] {
  const label = {
    finding: t('findings.closureReview.col.finding', 'Finding'),
    severity: t('findings.closureReview.col.severity', 'Severity'),
    asset: t('findings.closureReview.col.asset', 'Asset'),
    tool: t('findings.closureReview.col.tool', 'Tool'),
    scan: t('findings.closureReview.col.scan', 'Scan'),
  }
  return [
    {
      id: 'finding',
      meta: meta({
        kind: 'name',
        pin: 'start',
        label: label.finding,
      }),
      header: label.finding,
      enableHiding: false,
      enableSorting: false,
      cell: ({ row }) => (
        // The title takes the room the column has and never widens it.
        <div className="w-0 min-w-full">
          <ApprovalFindingLink
            findingId={row.original.finding_id}
            findingTitle={row.original.finding_title}
            lines={1}
          />
        </div>
      ),
    },
    {
      id: 'severity',
      meta: meta({ kind: 'severity', label: label.severity }),
      header: label.severity,
      enableSorting: false,
      cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
    },
    {
      id: 'asset',
      // The machine or repository is always shown.
      meta: meta({ kind: 'asset', label: label.asset }),
      header: label.asset,
      enableSorting: false,
      cell: ({ row }) =>
        row.original.asset_name ? (
          <div className="w-0 min-w-full">
            <CellText dir="auto">{toDisplayText(row.original.asset_name, 120)}</CellText>
          </div>
        ) : (
          <EmptyCell />
        ),
    },
    {
      id: 'method',
      // The reason is the last to give way: the scan, the tool and the time go
      // first. The phone card and Display > Columns keep what gave way.
      meta: meta({
        kind: 'text',
        dropOrder: 4,
        label: opts.methodLabel,
      }),
      header: opts.methodLabel,
      enableSorting: false,
      cell: ({ row }) => (
        <ClosureMethod method={opts.method(row.original)} evidence={row.original.evidence} />
      ),
    },
    {
      id: 'tool',
      meta: meta({
        kind: 'text',
        dropOrder: 2,
        label: label.tool,
      }),
      header: label.tool,
      enableSorting: false,
      cell: ({ row }) => {
        const tool = closureTool(row.original.evidence)
        return tool ? (
          <span className="block truncate text-muted-foreground">{tool}</span>
        ) : (
          <EmptyCell />
        )
      },
    },
    {
      id: 'at',
      meta: meta({ kind: 'datetime-recent', dropOrder: opts.atDropOrder, label: opts.atLabel }),
      header: opts.atLabel,
      enableSorting: false,
      cell: ({ row }) => <ClosureTime value={opts.at(row.original)} />,
    },
    {
      id: 'scan',
      meta: meta({ kind: 'id', dropOrder: 1, label: label.scan }),
      header: label.scan,
      enableSorting: false,
      cell: ({ row }) => {
        const scan = closureScanId(row.original.evidence)
        return scan ? (
          <span className="font-mono text-muted-foreground" title={scan}>
            {scan.slice(0, 8)}
          </span>
        ) : (
          <EmptyCell />
        )
      },
    },
  ]
}
