'use client'

/**
 * The detail of one asset of the attack paths list, opened over the list: the
 * finding most likely to let an attacker in, the possible path to it, and the
 * asset itself. The full picture (every path) is one link away.
 */

import { useState } from 'react'
import { Crown } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { HintText } from '@/components/ui/hint-text'
import { KevBadge } from '@/components/ui/kev-badge'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { Skeleton } from '@/components/ui/skeleton'
import { TextLink } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import { findingDetailHref } from '@/features/findings/lib/finding-link'
import { titleWithoutCve } from '@/features/findings/lib/finding-title'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { AddFindingsToTaskDialog } from '@/features/remediation-hub/components/add-findings-to-task-dialog'
import {
  DetailHeader,
  DetailSheet,
  DetailSheetFooter,
  ErrorState,
  KeyValueList,
  type KeyValueItem,
} from '@/features/shared'
import { DetailSection, DetailSections } from '@/features/shared/components/detail-sheet'
import { Permission, usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { useAttackPathDetail } from '../hooks/use-attack-path-detail'
import type { ExposureChain } from '../hooks/use-exposure-chains'
import { assetFindingsHref, attackPathHref, nodeByKey } from '../lib/attack-path-model'
import { useAttackPathLabels } from './attack-path-labels'
import { PossiblePathSteps } from './possible-path'

export interface AttackPathSheetProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The row to show; it stays while the sheet closes. */
  row: ExposureChain | null
  returnFocus: () => HTMLElement | null
}

/** The finding an attacker would most likely use first, and what to do with it. */
function WayIn({ assetId }: { assetId: string }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const remediationOn = useModuleEnabled('remediation')
  const { detail, error, isLoading, mutate } = useAttackPathDetail(assetId)
  const [taskOpen, setTaskOpen] = useState(false)
  const finding = detail ? nodeByKey(detail).get(detail.target)?.finding : undefined
  // Read, and nothing to say: no heading over an empty space.
  if (detail && !finding) return null
  return (
    <DetailSection title={t('prioritization.attackPaths.wayIn', 'Most likely way in')}>
      {finding ? (
        <div className="space-y-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span dir="auto" className="min-w-0 text-body font-medium break-words">
                {toDisplayText(titleWithoutCve(finding.title, finding.cveId) || finding.cveId)}
              </span>
              {finding.kev ? <KevBadge /> : <SeverityBadge severity={finding.severity} />}
            </div>
            {finding.cveId && <p className="text-dense text-muted-foreground">{finding.cveId}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild>
              <Link href={findingDetailHref(finding.id)}>
                {t('prioritization.attackPaths.openFinding', 'Open finding')}
              </Link>
            </Button>
            {remediationOn && can(Permission.RemediationWrite) && (
              <Button type="button" variant="outline" onClick={() => setTaskOpen(true)}>
                {t('prioritization.attackPaths.createTask', 'Create task')}
              </Button>
            )}
          </div>
          {taskOpen && (
            <AddFindingsToTaskDialog
              open
              onOpenChange={(o) => {
                if (!o) setTaskOpen(false)
              }}
              findings={[{ id: finding.id, title: finding.title || finding.cveId }]}
            />
          )}
        </div>
      ) : error && !isLoading ? (
        <ErrorState
          title={t('prioritization.errorTitle.attackPaths', 'attack paths')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-5 w-3/4" />
          <Skeleton className="h-control w-56" />
        </div>
      )}
    </DetailSection>
  )
}

export function AttackPathSheet({ open, onOpenChange, row, returnFocus }: AttackPathSheetProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const labels = useAttackPathLabels()
  if (!row) return null

  const canFindings = can(Permission.FindingsRead)
  const type = row.hops[row.hops.length - 1]?.assetType
  const crownLabel = t('prioritization.attackPaths.crownJewel', 'Crown jewel')
  const kev = t('prioritization.attackPaths.kevCount', '{n} known exploited', { n: row.kevCount })
  const critical = t('prioritization.attackPaths.criticalCount', '{n} critical', {
    n: row.criticalCount,
  })
  const both = row.kevCount > 0 && row.criticalCount > 0

  const items: KeyValueItem[] = [
    ...(row.targetCriticality
      ? [
          {
            key: 'criticality',
            label: t('prioritization.attackPath.node.criticality', 'Criticality'),
            value: labels.criticality(row.targetCriticality),
          },
        ]
      : []),
    {
      key: 'findings',
      label: t('prioritization.attackPaths.columnFindings', 'Findings'),
      value: (
        <div className="space-y-0.5">
          <div>{both ? `${kev}, ${critical}` : row.kevCount > 0 ? kev : critical}</div>
          {both && (
            <div className="text-dense text-muted-foreground">
              {t('prioritization.attackPaths.both', 'One finding can be in both.')}
            </div>
          )}
          {canFindings && (
            <TextLink href={assetFindingsHref(row.targetId)} className="text-signal-text">
              {t('prioritization.attackPaths.allFindings', 'See all findings of this asset')}
            </TextLink>
          )}
        </div>
      ),
    },
  ]

  return (
    <DetailSheet
      open={open}
      onOpenChange={onOpenChange}
      returnFocus={returnFocus}
      header={
        <DetailHeader
          title={toDisplayText(row.targetName)}
          badges={row.isCrownJewel ? <Crown className="size-4 shrink-0" aria-hidden /> : undefined}
          meta={[type ? labels.assetType(type) : null, row.isCrownJewel ? crownLabel : null]}
          onClose={() => onOpenChange(false)}
        />
      }
    >
      <DetailSections>
        {canFindings && <WayIn key={row.targetId} assetId={row.targetId} />}
        <DetailSection
          title={
            <HintText
              hint={t(
                'components.possiblePath.hint',
                'Worked out from your asset relationships and open findings. Nobody has checked that an attacker can follow it.'
              )}
            >
              {t('prioritization.attackPaths.columnPath', 'Possible path')}
            </HintText>
          }
        >
          <PossiblePathSteps steps={row.hops} linkFindings={canFindings} />
        </DetailSection>
        <DetailSection title={t('prioritization.attackPaths.about', 'About this asset')}>
          <KeyValueList items={items} />
        </DetailSection>
      </DetailSections>
      <DetailSheetFooter>
        <Button asChild variant="outline">
          <Link href={attackPathHref(row.targetId)}>
            {t('prioritization.attackPaths.everyPath', 'See every path to this asset')}
          </Link>
        </Button>
      </DetailSheetFooter>
    </DetailSheet>
  )
}
