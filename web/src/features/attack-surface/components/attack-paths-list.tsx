'use client'

/**
 * Attack paths, first page: the assets the internet can reach that have a
 * known exploited or critical finding, in the order of the API (most urgent
 * first). A row opens the detail of its asset over the list; its name is a
 * real link to every path to that asset (`?target=`). Data:
 * GET /api/v1/attack-surface/exposure-chains, in the viewer's data scope
 * (server/docs/architecture/attack-paths.md).
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Crown, Network, ShieldCheck } from 'lucide-react'
import Link from '@/components/link'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { HintText } from '@/components/ui/hint-text'
import { KevBadge } from '@/components/ui/kev-badge'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { TextLink } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  EmptyState,
  ErrorState,
  FilterSelect,
  NoAccessState,
  PageHeader,
  PageStack,
} from '@/features/shared'
import { ChipList } from '@/features/assets/components/service-cells'
import { CellNameLine } from '@/features/shared/components/cell-name-line'
import { RowNameLink } from '@/features/shared/components/row-name-link'
import { useIsMobile } from '@/hooks/use-mobile'
import { useUrlFilter } from '@/hooks/use-url-param'
import { formatNumber } from '@/lib/app-locale'
import { Permission, usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { useExposureChains, type ExposureChain } from '../hooks/use-exposure-chains'
import { attackPathHref } from '../lib/attack-path-model'
import {
  isShowFilter,
  narrowRows,
  SEARCH_FROM_ROWS,
  type ShowFilter,
} from '../lib/attack-path-rows'
import { useAttackPathLabels } from './attack-path-labels'
import { AttackPathSheet } from './attack-path-sheet'
import { PossiblePathLine } from './possible-path'

/** The link of a row's name, where the focus goes back to when its detail closes. */
function rowLink(id: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(
    `[data-slot="row-name-link"][href="${CSS.escape(attackPathHref(id))}"]`
  )
}

function useColumns(onOpen: (row: ExposureChain) => void): ColumnDef<ExposureChain>[] {
  const { t } = useTranslation()
  const labels = useAttackPathLabels()
  return useMemo(() => {
    const asset = t('prioritization.attackPaths.columnAsset', 'Asset')
    const path = t('prioritization.attackPaths.columnPath', 'Possible path')
    const findings = t('prioritization.attackPaths.columnFindings', 'Findings')
    const kevHint = t(
      'prioritization.attackPaths.kevHint',
      'KEV: a known exploited vulnerability, already used in real attacks.'
    )
    const pathHint = t(
      'components.possiblePath.tip',
      'Worked out from your asset relationships and open findings. Nobody has checked that an attacker can follow it.'
    )
    return [
      {
        id: 'asset',
        header: asset,
        enableSorting: false,
        enableHiding: false,
        meta: { kind: 'name', label: asset, pin: 'start' },
        cell: ({ row: { original: r } }) => {
          const type = r.hops[r.hops.length - 1]?.assetType
          return (
            <CellNameLine
              name={
                <RowNameLink href={attackPathHref(r.targetId)} onOpen={() => onOpen(r)}>
                  {toDisplayText(r.targetName)}
                </RowNameLink>
              }
              marks={
                r.isCrownJewel ? (
                  <Crown
                    className="size-4"
                    role="img"
                    aria-label={t('prioritization.attackPaths.crownJewel', 'Crown jewel')}
                  />
                ) : undefined
              }
              note={type ? labels.assetType(type) : undefined}
            />
          )
        },
      },
      {
        id: 'path',
        header: () => (
          <HintText hint={pathHint} srHint={pathHint}>
            {path}
          </HintText>
        ),
        enableSorting: false,
        meta: {
          kind: 'text',
          label: path,
          // The findings say why a row is urgent; the path is also in the detail.
          dropOrder: 1,
          maxWidth: 240,
          sizeReason:
            'at 1100px a long name and a long path took the room of the findings column, which then dropped',
        },
        cell: ({ row }) => <PossiblePathLine before={row.original.hops.slice(0, -1)} />,
      },
      {
        id: 'findings',
        header: () => (
          <HintText hint={kevHint} srHint={kevHint}>
            {findings}
          </HintText>
        ),
        enableSorting: false,
        meta: { kind: 'signals', label: findings },
        cell: ({ row: { original: r } }) => {
          const kev = t('components.kev.count', 'KEV {count}', { count: formatNumber(r.kevCount) })
          const critical = t('prioritization.attackPaths.criticalCount', '{n} critical', {
            n: formatNumber(r.criticalCount),
          })
          return (
            <ChipList
              label={findings}
              items={[
                ...(r.kevCount > 0
                  ? [{ key: 'kev', text: kev, node: <KevBadge title={kevHint} label={kev} /> }]
                  : []),
                ...(r.criticalCount > 0
                  ? [
                      {
                        key: 'critical',
                        text: critical,
                        node: <SeverityBadge severity="critical">{critical}</SeverityBadge>,
                      },
                    ]
                  : []),
              ]}
            />
          )
        },
      },
    ]
  }, [t, labels, onOpen])
}

export function AttackPathsList() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const isPhone = useIsMobile()
  const { chains: data, error, mutate } = useExposureChains()
  const [q, setQ] = useUrlFilter('q', '')
  const [showRaw, setShow] = useUrlFilter('show', '')
  const show: ShowFilter | '' = isShowFilter(showRaw) ? showRaw : ''

  const rows = useMemo(() => data?.chains ?? [], [data])
  const shown = useMemo(() => narrowRows(rows, q, show), [rows, q, show])
  const total = data?.summary.totalChains ?? 0
  const capped = total > rows.length
  const narrowed = q.trim() !== '' || show !== ''
  // Once drawn, the search stays: clearing it must not take the field away.
  const [toolsUsed, setToolsUsed] = useState(false)
  if (narrowed && !toolsUsed) setToolsUsed(true)
  const tools = rows.length >= SEARCH_FROM_ROWS || narrowed || toolsUsed

  const [row, setRow] = useState<ExposureChain | null>(null)
  const [open, setOpen] = useState(false)
  // Made once, so the columns keep their identity.
  const [openRow] = useState(() => (r: ExposureChain) => {
    setRow(r)
    setOpen(true)
  })
  const columns = useColumns(openRow)

  const title = t('prioritization.attackPaths.title', 'Attack paths')
  const subject = t('prioritization.errorTitle.attackPaths', 'attack paths')
  const canRead = can(Permission.AttackPathsRead)
  const goToAssets = t('prioritization.goToAssets', 'Go to assets')

  const countText = capped
    ? t('prioritization.attackPaths.firstOf', 'Showing the first {n} of {total}', {
        n: formatNumber(rows.length),
        total: formatNumber(total),
      })
    : shown.length > 0
      ? t(
          'prioritization.attackPaths.count',
          '{n, plural, one {# asset} other {# assets}}, most urgent first',
          { n: shown.length }
        )
      : null

  const countLine = countText ? (
    <HintText
      className="text-dense text-muted-foreground"
      hint={t(
        'prioritization.attackPaths.orderTip',
        'Known exploited findings count most, then critical ones. Important assets and assets closer to the internet come higher.'
      )}
    >
      {countText}
    </HintText>
  ) : undefined

  let body: React.ReactNode
  if (!canRead) {
    body = <NoAccessState title={subject} permission={Permission.AttackPathsRead} />
  } else if (error && !data) {
    body = <ErrorState title={subject} error={error} onRetry={() => void mutate()} />
  } else if (data && rows.length === 0) {
    body = data.summary.hasRelationshipData ? (
      <EmptyState
        icon={ShieldCheck}
        title={t(
          'prioritization.attackPaths.emptyTitle',
          'Nothing urgent reachable from the internet'
        )}
        description={t(
          'prioritization.attackPaths.emptyDescription',
          'Based on the assets you can see and the relationships known today.'
        )}
      />
    ) : (
      <EmptyState
        icon={Network}
        title={t('prioritization.attackPaths.noRelationshipsTitle', 'No relationships yet')}
        description={t(
          'prioritization.attackPaths.noRelationships',
          'Paths follow the relationships between assets. A discovery scan or an import adds them.'
        )}
        action={
          <Button size="sm" asChild>
            <Link href="/assets">{goToAssets}</Link>
          </Button>
        }
      />
    )
  } else {
    body = (
      <DataTable
        columns={columns}
        data={shown}
        caption={title}
        getRowId={(r) => r.targetId}
        onRowClick={openRow}
        isLoading={!data}
        showToolbar={tools}
        search={{
          value: q,
          onChange: setQ,
          placeholder: capped
            ? t('prioritization.attackPaths.searchFirst', 'Search these {n}', {
                n: formatNumber(rows.length),
              })
            : t('prioritization.attackPaths.search', 'Search by asset'),
        }}
        toolbarStart={
          <FilterSelect<ShowFilter>
            label={t('prioritization.attackPaths.show', 'Show')}
            value={show}
            onChange={setShow}
            options={[
              { value: 'kev', label: t('prioritization.attackPaths.showKev', 'Known exploited') },
              { value: 'crown', label: t('prioritization.attackPaths.showCrown', 'Crown jewels') },
              {
                value: 'direct',
                label: t('prioritization.attackPaths.direct', 'Directly on the internet'),
              },
            ]}
          />
        }
        toolbarEnd={isPhone ? undefined : countLine}
        // On a phone the search keeps its line whole.
        toolbarBelow={isPhone ? countLine : undefined}
        beforeRows={
          data && !data.summary.hasRelationshipData ? (
            <p className="text-body text-muted-foreground">
              {t(
                'prioritization.attackPaths.directOnly',
                'Only assets directly on the internet are listed. Longer paths need relationships between assets.'
              )}{' '}
              <TextLink href="/assets" variant="inline">
                {goToAssets}
              </TextLink>
            </p>
          ) : undefined
        }
        isFiltered={narrowed}
        onClearFilters={() => {
          setQ('')
          setShow('')
        }}
      />
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={title}
          description={t(
            'prioritization.attackPaths.description',
            'Assets the internet can reach that have a known exploited or critical finding.'
          )}
        />
        {body}
      </PageStack>
      <AttackPathSheet
        open={open}
        onOpenChange={setOpen}
        row={row}
        returnFocus={() => (row ? rowLink(row.targetId) : null)}
      />
    </Main>
  )
}
