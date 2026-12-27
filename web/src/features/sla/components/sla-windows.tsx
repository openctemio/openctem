'use client'

import { Timer } from 'lucide-react'

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SEVERITY_DOT_COLORS } from '@/lib/severity-colors'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'

import { useAssetSlaPolicyApi, type SlaPolicy } from '../api/use-sla-policies-api'
import { DEFAULT_KEV_CAP_DAYS, NO_SLA } from '../schemas/sla-policy-schema'
import {
  SEVERITY_LABEL_KEYS,
  SEVERITY_LABELS,
  SEVERITY_LEVELS,
  type SeverityLevel,
} from '@/lib/severity'

/** The windows a policy (or the platform default) sets, in days. */
export type SlaWindowValues = Pick<
  SlaPolicy,
  | 'p0_days'
  | 'p1_days'
  | 'p2_days'
  | 'p3_days'
  | 'critical_days'
  | 'high_days'
  | 'medium_days'
  | 'low_days'
  | 'info_days'
  | 'kev_cap_days'
  | 'warning_threshold_pct'
  | 'escalation_enabled'
>

export const PRIORITY_WINDOWS: {
  key: 'p0_days' | 'p1_days' | 'p2_days' | 'p3_days'
  label: string
}[] = [
  { key: 'p0_days', label: 'P0' },
  { key: 'p1_days', label: 'P1' },
  { key: 'p2_days', label: 'P2' },
  { key: 'p3_days', label: 'P3' },
]

export const SEVERITY_WINDOWS: {
  key: `${SeverityLevel}_days`
  label: string
  short: string
  dot: SeverityLevel
}[] = SEVERITY_LEVELS.map((s) => ({
  key: `${s}_days` as const,
  label: SEVERITY_LABELS[s],
  short: SEVERITY_LABELS[s].charAt(0),
  dot: s,
}))

/** "12d", or "no SLA" for an info window of 0. */
export function formatSlaWindow(days: number): string {
  return days === NO_SLA ? 'no SLA' : `${days}d`
}

/**
 * Compact, two-row rendering of a policy's windows: the priority-class row
 * (which decides the deadline of every classified finding) first, then the
 * severity row (findings without a class).
 */
export function SlaWindows({ policy }: { policy: SlaWindowValues }) {
  const { t } = useTranslation()
  const kevCap = policy.kev_cap_days ?? DEFAULT_KEV_CAP_DAYS
  return (
    <div className="flex flex-col gap-y-1.5">
      <div
        className="flex flex-wrap items-center gap-x-3 gap-y-1.5"
        aria-label={t('settings.slaPolicies.windows.priority', 'Priority-class windows')}
      >
        {PRIORITY_WINDOWS.map((w) => (
          <div key={w.key} className="flex items-center gap-1 text-sm tabular-nums">
            <span className="text-muted-foreground">{w.label}</span>
            <span className="font-medium">
              {t('settings.slaPolicies.kevCapDays', '{days}d', { days: policy[w.key] })}
            </span>
          </div>
        ))}
        <div
          className="flex items-center gap-1 text-sm tabular-nums"
          data-slot="sla-kev-cap"
          title={t(
            'settings.slaPolicies.kevCapTitle',
            'Known exploited (CISA KEV) findings are due within this many days of being seen as KEV'
          )}
        >
          <span className="text-muted-foreground">
            {t('settings.slaPolicies.kevCapShort', 'KEV')}
          </span>
          <span className="font-medium">
            {kevCap > 0
              ? t('settings.slaPolicies.kevCapDays', '{days}d', { days: kevCap })
              : t('settings.slaPolicies.kevCapOff', 'off')}
          </span>
        </div>
      </div>
      <div
        className="flex flex-wrap items-center gap-x-3 gap-y-1.5"
        aria-label={t('settings.slaPolicies.windows.severity', 'Severity windows')}
      >
        {SEVERITY_WINDOWS.map((w) => (
          <div
            key={w.key}
            className="flex items-center gap-1.5 text-xs tabular-nums text-muted-foreground"
            title={t(SEVERITY_LABEL_KEYS[w.dot], w.label)}
          >
            <span className={cn('h-2 w-2 rounded-full', SEVERITY_DOT_COLORS[w.dot])} />
            <span>{t(SEVERITY_LABEL_KEYS[w.dot], w.label)}</span>
            <span>
              {policy[w.key] === NO_SLA
                ? t('settings.slaPolicies.windows.noSla', 'no SLA')
                : t('settings.slaPolicies.kevCapDays', '{days}d', { days: policy[w.key] })}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

/**
 * The SLA policy that actually governs an asset (its override, else the
 * tenant default, else the platform defaults), read from the API.
 */
export function AssetSlaPolicyCard({ assetId }: { assetId: string }) {
  const { t } = useTranslation()
  const { data: policy, isLoading } = useAssetSlaPolicyApi(assetId)
  const source = !policy
    ? t('settings.slaPolicies.asset.loadFailed', 'The SLA policy could not be loaded.')
    : policy.is_platform_default
      ? t(
          'settings.slaPolicies.asset.platformDefaults',
          'Platform defaults (no SLA policy is configured)'
        )
      : policy.name

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Timer className="h-4 w-4" />
          {t('settings.slaPolicies.asset.title', 'SLA policy')}
        </CardTitle>
        <CardDescription>{isLoading ? t('common.loading', 'Loading…') : source}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {isLoading ? (
          <Skeleton className="h-10 w-full" />
        ) : !policy ? null : (
          <>
            <SlaWindows policy={policy} />
            <p className="text-xs text-muted-foreground">
              {t(
                'settings.slaPolicies.asset.windowsNote',
                'Findings with a priority class use the P0–P3 windows; others use the severity windows. Warning at {pct}% of the window.',
                { pct: policy.warning_threshold_pct }
              )}{' '}
              {policy.escalation_enabled
                ? t('settings.slaPolicies.asset.noticesOn', 'Deadline notifications are on.')
                : t('settings.slaPolicies.asset.noticesOff', 'Deadline notifications are off.')}
            </p>
          </>
        )}
      </CardContent>
    </Card>
  )
}
