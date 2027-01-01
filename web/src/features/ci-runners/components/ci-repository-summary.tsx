'use client'

/**
 * A repository page's CI/CD summary: the last run (when and what it
 * decided), the gate setting in force (read-only) and links to CI/CD, where
 * runs and the gate are managed. Needs scans:ci:read; without it nothing is
 * shown. The API limits runs to the caller's data scope.
 */

import Link from '@/components/link'
import { ShieldCheck } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { DetailField, DetailFieldGrid, ErrorState, RelativeTime } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { Permission, usePermissions } from '@/lib/permissions'
import { safeHref } from '@/lib/safe-href'

import { useCIRuns, useRepositoryGateSettings } from '../api/use-ci'
import { CICloseRefusal } from './ci-close-refusal'
import { VerdictBadge } from './ci-runs-view'

/** Where a repository's runs are listed. */
export function repositoryCICDHref(repositoryAssetId: string): string {
  return `/ci-cd?repository=${encodeURIComponent(repositoryAssetId)}`
}

/** Where the gate is changed. */
export const GATE_SETTINGS_HREF = '/ci-cd?tab=gate'

export function CIRepositorySummaryCard({ repositoryAssetId }: { repositoryAssetId: string }) {
  const { can } = usePermissions()
  if (!can(Permission.CIRead)) return null
  return <SummaryCard repositoryAssetId={repositoryAssetId} />
}

function SummaryCard({ repositoryAssetId }: { repositoryAssetId: string }) {
  const { t } = useTranslation()
  const runs = useCIRuns({ repositoryAssetId, perPage: 1 })
  const gate = useRepositoryGateSettings(repositoryAssetId)
  const run = runs.data?.data?.[0]
  const mode = gate.data?.fields?.find((f) => f.field === 'mode')?.value

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4" aria-hidden />
          {t('assets.repository.ci.title', 'CI/CD')}
        </CardTitle>
        <Button asChild size="sm" variant="outline">
          <Link href={safeHref(repositoryCICDHref(repositoryAssetId)) ?? '/ci-cd'}>
            {t('assets.repository.ci.open', 'Open in CI/CD')}
          </Link>
        </Button>
      </CardHeader>
      <CardContent>
        {runs.error ? (
          <ErrorState
            title={t('assets.repository.ci.title', 'CI/CD')}
            error={runs.error}
            onRetry={() => runs.mutate()}
          />
        ) : runs.isLoading || !runs.data ? (
          <div className="space-y-2" data-testid="ci-summary-loading">
            <Skeleton className="h-5 w-1/2" />
            <Skeleton className="h-5 w-1/3" />
          </div>
        ) : (
          <div className="space-y-3">
            <DetailFieldGrid>
              <DetailField label={t('assets.repository.ci.lastRun', 'Last run')}>
                {run ? (
                  <span className="flex flex-wrap items-center gap-2">
                    <VerdictBadge
                      verdict={run.verdict}
                      wouldFail={run.would_fail}
                      status={run.status}
                    />
                    <RelativeTime date={run.evaluated_at ?? run.created_at} />
                  </span>
                ) : (
                  <span className="text-muted-foreground">
                    {t('assets.repository.ci.noRuns', 'No runs yet')}
                  </span>
                )}
              </DetailField>
              <DetailField label={t('assets.repository.ci.gate', 'Gate')}>
                <span className="flex flex-wrap items-center gap-2">
                  {mode === 'enforce' || mode === 'warn' ? (
                    <span>
                      {mode === 'enforce'
                        ? t('assets.repository.ci.gateBlocks', 'Blocks pull requests')
                        : t('assets.repository.ci.gateWarns', 'Warns only')}
                    </span>
                  ) : (
                    <span className="text-muted-foreground">
                      {t('assets.repository.ci.gateUnknown', 'Not available')}
                    </span>
                  )}
                  <Link href={GATE_SETTINGS_HREF} className="text-primary hover:underline">
                    {t('assets.repository.ci.gateChange', 'Change gate')}
                  </Link>
                </span>
              </DetailField>
            </DetailFieldGrid>
            {/* A pull request run never closes: saying so on every card is noise. */}
            {run && run.close_refusal !== 'not_a_push' && (
              <CICloseRefusal reason={run.close_refusal} />
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
