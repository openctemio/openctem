'use client'

import { useCallback } from 'react'
import { toast } from 'sonner'
import { ListChecks, Loader2 } from 'lucide-react'
import { DetailSectionBlock } from '@/features/shared/components/detail/detail-section-block'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { useFindingControls, useAutoMapFinding } from '@/features/compliance/api/use-compliance-api'
import { EmptyState } from '@/features/shared/components/empty-state'

interface ComplianceMappingCardProps {
  findingId: string
}

/**
 * ComplianceMappingCard shows the compliance controls a finding is mapped to and
 * offers one-click deterministic auto-mapping to OWASP Top 10 controls (from the
 * finding's OWASP ids / CWEs). Pairs with api /controls/auto-map.
 */
export function ComplianceMappingCard({ findingId }: ComplianceMappingCardProps) {
  const { t } = useTranslation()
  const { data, isLoading, mutate } = useFindingControls(findingId)
  const { trigger: autoMap, isMutating } = useAutoMapFinding(findingId)
  const { hasPermission } = usePermissions()

  const mappings = data?.data ?? []

  const handleAutoMap = useCallback(async () => {
    try {
      const res = await autoMap()
      const count = res?.count ?? 0
      if (count > 0) {
        toast.success(
          count === 1
            ? t('findings.complianceCard.mappedOne', 'Mapped to {count} OWASP control', { count })
            : t('findings.complianceCard.mappedMany', 'Mapped to {count} OWASP controls', { count })
        )
      } else {
        toast.info(
          t('findings.complianceCard.noneToMap', 'No new OWASP controls to map for this finding')
        )
      }
      void mutate()
    } catch (e) {
      toast.error(
        getErrorMessage(e, t('findings.complianceCard.autoMapFailed', 'Failed to auto-map finding'))
      )
    }
  }, [autoMap, mutate, t])

  // A flat block of the Evidence tab (decision D5), not a framed card.
  return (
    <DetailSectionBlock
      title={t('findings.complianceCard.title', 'Compliance controls')}
      count={mappings.length > 0 ? mappings.length : undefined}
      actions={
        hasPermission('compliance:mappings:write') ? (
          <Button size="sm" variant="outline" onClick={handleAutoMap} disabled={isMutating}>
            {isMutating ? (
              <Loader2 className="me-1.5 h-3.5 w-3.5 animate-spin" />
            ) : (
              <ListChecks className="me-1.5 h-3.5 w-3.5" />
            )}
            {t('findings.complianceCard.autoMap', 'Auto-map to OWASP')}
          </Button>
        ) : undefined
      }
    >
      {isLoading ? (
        <p className="text-muted-foreground text-sm">
          {t('findings.complianceCard.loading', 'Loading control mappings…')}
        </p>
      ) : mappings.length === 0 ? (
        <EmptyState
          card={false}
          title={t('findings.complianceCard.empty', 'Not mapped to any control yet')}
          description={t(
            'findings.complianceCard.emptyHint',
            "Use Auto-map to derive OWASP Top 10 controls from this finding's CWE / OWASP classification."
          )}
        />
      ) : (
        <div className="flex flex-wrap gap-2">
          {mappings.map((m) => (
            <Badge key={m.id} variant="secondary" className="font-normal">
              {m.impact}
            </Badge>
          ))}
        </div>
      )}
    </DetailSectionBlock>
  )
}
