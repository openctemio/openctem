'use client'

import { useCallback, useState } from 'react'
import { toast } from 'sonner'
import { Download } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { MetricStrip, formatRiskScore } from '@/features/shared'
import { Can, Permission } from '@/lib/permissions'
import { WidgetError } from '@/features/dashboard/components/widget-error'
import { DRILL } from '@/features/dashboard/lib/drill'
import { OPEN_FIGURE_LINKS } from '@/features/dashboard/components/open-findings-card'
import {
  PERIOD_OPTIONS,
  formatPct,
  formatCount,
  type Period,
} from '@/features/dashboard/lib/format'
import { useExecutiveSummary, downloadExecutiveSummaryCsv } from '../hooks/use-report-schedules'
import { useTranslation } from '@/context/i18n-provider'

export function ExecutiveSummarySection() {
  const { t, locale } = useTranslation()
  const [days, setDays] = useState<Period>('30')
  const [downloading, setDownloading] = useState(false)
  const { summary, error, isLoading, retry } = useExecutiveSummary(parseInt(days, 10))

  // The same figure as the open findings card: the work, with the
  // informational findings told beside it and never added in.
  const open = summary?.open
  const openWork = open ? open.work : summary?.findings_total

  const handleDownload = useCallback(async () => {
    setDownloading(true)
    try {
      await downloadExecutiveSummaryCsv(parseInt(days, 10))
      toast.success(t('reports.executive.exported', 'Executive summary exported'))
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('reports.executive.exportFailed', 'Export failed')
      )
    } finally {
      setDownloading(false)
    }
  }, [days, t])

  return (
    <section className="space-y-3">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h2 className="text-section">{t('reports.executive.title', 'Executive summary')}</h2>
          <p className="text-sm text-muted-foreground">
            {t(
              'reports.executiveHint',
              'Risk, findings, time limits and average time to fix for the selected period.'
            )}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Select value={days} onValueChange={(v) => setDays(v as Period)}>
            <SelectTrigger aria-label={t('insights.period.label', 'Period')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PERIOD_OPTIONS.map((r) => (
                <SelectItem key={r.value} value={r.value}>
                  {t(r.labelKey, r.fallback)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {/* The export route is gated on the same grant as the summary itself. */}
          <Can permission={Permission.DashboardRead}>
            <Button variant="outline" size="sm" onClick={handleDownload} disabled={downloading}>
              <Download className="h-4 w-4" />
              {downloading
                ? t('reports.executive.preparing', 'Preparing…')
                : t('reports.executive.download', 'Download CSV')}
            </Button>
          </Can>
        </div>
      </div>
      {!summary && error ? (
        <WidgetError onRetry={() => void retry()} className="rounded-lg border py-6" />
      ) : (
        // metric-error-ok: a failed read with no data shows the error state above; a failed refresh keeps the numbers read
        <MetricStrip
          loading={isLoading}
          items={[
            {
              key: 'risk',
              label: t('reports.executive.risk', 'Risk score'),
              value:
                summary?.risk_score_current != null
                  ? formatRiskScore(summary.risk_score_current)
                  : '—',
              hint:
                summary && summary.risk_score_current === null
                  ? t('insights.notMeasured.noScan', 'No asset was scanned yet')
                  : undefined,
              href: DRILL.open,
            },
            {
              key: 'open',
              label: t('reports.executive.open', 'Open findings'),
              value: openWork === undefined ? '—' : formatCount(openWork, locale),
              hint:
                open && open.informational > 0
                  ? t('insights.openFindings.informational', 'Plus {count} informational', {
                      count: formatCount(open.informational, locale),
                    })
                  : undefined,
              href: open ? OPEN_FIGURE_LINKS.work : DRILL.open,
            },
            {
              key: 'p0',
              label: t('reports.executive.p0', 'Highest priority open (P0)'),
              value: summary ? summary.p0_open : '—',
              tone: 'danger',
              href: DRILL.p0Open,
            },
            {
              key: 'sla',
              label: t('dashboardMetrics.executive.sla'),
              value: summary ? formatPct(summary.sla_compliance_pct, { n: openWork, locale }) : '—',
              href: DRILL.slaBreached,
            },
          ]}
        />
      )}
    </section>
  )
}
