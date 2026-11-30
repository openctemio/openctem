'use client'

/**
 * "Is this network yours?" on the Review tab (research/425): the networks
 * another organization announces that the organization's names resolve to,
 * one row each in the shared table, with one clear set of decisions:
 *
 * - Ours: records the whole network as the organization's (a network seed).
 *   Its addresses that in-scope names resolve to, now and later, may join
 *   scope through the approval rules. POST /easm/suggestions/networks/ours.
 * - Not ours: records the network as not the organization's and marks its
 *   addresses not yours; the question is not asked again.
 *   POST /easm/suggestions/networks/not-ours.
 * - More > Add only these addresses: adds the listed addresses to scope
 *   without claiming the network (new addresses in it are still asked
 *   about). POST /easm/suggestions/addresses/add, third-party opt-in.
 * - More > Mark only these addresses not ours: marks the listed addresses
 *   without answering for the network. POST /easm/suggestions/addresses/reject.
 *
 * Several networks at once go through the bulk bar (Mark as ours, Mark as
 * not ours): the parent confirms and sends the same per-network calls, so
 * every network keeps its own permission check, step-up, audit row and undo.
 * The server checks every key against the caller's own card; this component
 * decides nothing.
 */

import { useCallback, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { ChevronDown, ChevronUp } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { useTranslation } from '@/context/i18n-provider'
import type { EASMSuggestionAddress, EASMSuggestionGroup } from '@/lib/api/generated'
import { DataTable, type DataTableBulk } from '@/features/shared/components/data-table'
import { ListCount, ListToolbarTitle } from '@/features/shared/components/list-title-row'
import { TruncatedText } from '@/features/shared/components/truncated-text'
import { BreakText } from '@/features/shared/components/break-text'
import { QueueCard, QueueDecisionActions } from '@/features/shared/components/queue'
import { useEASMSuggestions } from '../hooks/use-easm-suggestions'

type TFn = ReturnType<typeof useTranslation>['t']

const K = 'attackSurface.decide.groups'

/** How many source names a row shows before "+N". */
export const SEEN_FROM_SHOWN = 2

/** The most networks one bulk decision sends (one request each). */
export const NETWORK_BULK_MAX = 50

function plural(t: TFn, key: string, count: number, one: string, other: string, vars = {}) {
  return count === 1
    ? t(`${key}.one`, one, { count, ...vars })
    : t(`${key}.other`, other, { count, ...vars })
}

/** The network as people read it: its AS number and the announcing organization. */
function networkLabel(g: EASMSuggestionGroup): string {
  return [g.asn, g.org].filter(Boolean).join(' ')
}

export interface NetworkQuestionActions {
  /** Scope write: Ours and Add only these addresses. */
  canAdd: boolean
  /** Assets write: Not ours and Mark only these addresses not ours. */
  canDecide: boolean
  onOurs: (groups: EASMSuggestionGroup[]) => void
  onNotOurs: (groups: EASMSuggestionGroup[]) => void
  onAddOnly: (g: EASMSuggestionGroup) => void
  onRejectOnly: (g: EASMSuggestionGroup) => void
}

export function NetworkQuestionTable({
  groups,
  byAddress,
  resetKey,
  ...act
}: NetworkQuestionActions & {
  groups: EASMSuggestionGroup[]
  byAddress: Map<string, EASMSuggestionAddress>
  /** Changes after a decision, to clear the table's selection. */
  resetKey: number
}) {
  const { t } = useTranslation()
  const [chosen, setChosen] = useState<EASMSuggestionGroup[]>([])
  // The same read as the panel (one SWR key): its error and Retry.
  const { error, mutate } = useEASMSuggestions()
  const heading = t(`${K}.askedHeading`, 'Is this network yours?')

  const { canAdd, canDecide, onOurs, onNotOurs, onAddOnly, onRejectOnly } = act
  const decisions = useCallback(
    (g: EASMSuggestionGroup, layout: 'row' | 'compact') => {
      const name = networkLabel(g)
      const count = g.addresses?.length ?? 0
      const both = canAdd && canDecide
      // Ours and Not ours are the row's two decisions; a viewer who may
      // make only one of them finds it in More (the API refuses the other).
      const menu: ActionMenuEntry[] = []
      if (!both && canAdd)
        menu.push({ id: 'ours', label: t(`${K}.ours`, 'Ours'), onSelect: () => onOurs([g]) })
      if (!both && canDecide)
        menu.push({
          id: 'not-ours',
          label: t(`${K}.notOursNetwork`, 'Not ours'),
          onSelect: () => onNotOurs([g]),
        })
      if (canAdd)
        menu.push({
          id: 'add-only',
          group: 'only',
          label: plural(
            t,
            `${K}.addOnly`,
            count,
            'Add only this address',
            'Add only these {count} addresses'
          ),
          onSelect: () => onAddOnly(g),
        })
      if (canDecide)
        menu.push({
          id: 'reject-only',
          group: 'only',
          label: plural(
            t,
            `${K}.rejectOnly`,
            count,
            'Mark only this address not ours',
            'Mark only these {count} addresses not ours'
          ),
          onSelect: () => onRejectOnly(g),
        })
      return (
        <QueueDecisionActions
          name={name}
          itemId={g.key}
          layout={layout}
          canDecide={both}
          onApprove={() => onOurs([g])}
          onReject={() => onNotOurs([g])}
          approveLabel={t(`${K}.ours`, 'Ours')}
          rejectLabel={t(`${K}.notOursNetwork`, 'Not ours')}
          approveAccessibleName={t(`${K}.oursNamed`, '{network} is ours', { network: name })}
          rejectAccessibleName={t(`${K}.notOursNamed`, '{network} is not ours', {
            network: name,
          })}
          menu={menu.length > 0 ? menu : undefined}
        />
      )
    },
    [canAdd, canDecide, onOurs, onNotOurs, onAddOnly, onRejectOnly, t]
  )

  const columns = useMemo<ColumnDef<EASMSuggestionGroup>[]>(() => {
    const label = {
      network: t(`${K}.col.network`, 'Network'),
      addresses: t(`${K}.col.addresses`, 'Addresses'),
      seen: t(`${K}.col.seenFrom`, 'Seen from'),
      decide: t(`${K}.col.decide`, 'Decide'),
    }
    const cols: ColumnDef<EASMSuggestionGroup>[] = [
      {
        id: 'network',
        meta: { kind: 'name', label: label.network },
        header: label.network,
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => <NetworkCell g={row.original} />,
      },
      {
        id: 'addresses',
        meta: { kind: 'text', label: label.addresses },
        header: label.addresses,
        enableSorting: false,
        cell: ({ row }) => <AddressesCell g={row.original} byAddress={byAddress} />,
      },
      {
        id: 'seen',
        meta: { kind: 'tags', label: label.seen, dropOrder: 1 },
        header: label.seen,
        enableSorting: false,
        cell: ({ row }) => <SeenFrom names={row.original.resolved_from ?? []} />,
      },
    ]
    if (canAdd || canDecide)
      cols.push({
        id: 'decide',
        meta: { kind: 'decisions', label: label.decide },
        header: () => <span className="sr-only">{label.decide}</span>,
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => decisions(row.original, 'row'),
      })
    return cols
  }, [canAdd, canDecide, byAddress, decisions, t])

  const runBulk = (fn: (gs: EASMSuggestionGroup[]) => void) => () => fn(chosen)
  const bulk: DataTableBulk<EASMSuggestionGroup> | undefined =
    canAdd || canDecide
      ? {
          rowLabel: networkLabel,
          noun: (count) =>
            t(`${K}.bulkNoun`, '{count, plural, one {network} other {networks}} selected', {
              count,
            }),
          onSelectionChange: (sel) => setChosen(sel && sel.kind === 'ids' ? sel.rows : []),
          actions: (
            <>
              {canAdd && (
                <Button variant="ghost" size="sm" onClick={runBulk(onOurs)}>
                  {t(`${K}.markOurs`, 'Mark as ours')}
                </Button>
              )}
              {canDecide && (
                <Button variant="ghost" size="sm" onClick={runBulk(onNotOurs)}>
                  {t(`${K}.markNotOurs`, 'Mark as not ours')}
                </Button>
              )}
            </>
          ),
        }
      : undefined

  return (
    <section aria-label={heading} data-testid="decide-asked-groups">
      <DataTable
        columns={columns}
        data={groups}
        getRowId={(g) => g.key ?? networkLabel(g)}
        caption={heading}
        columnSizing="content"
        sizingKey={groups.length}
        // A failed refresh keeps the rows on screen and says so, with Retry.
        error={error}
        onRetry={() => void mutate()}
        errorTitle={t('attackSurface.decide.errorTitle', 'the suggestions')}
        showSearch={false}
        showColumnToggle={false}
        showSelectionCount={false}
        showPagination={groups.length > 25}
        bulk={bulk}
        resetSelectionKey={resetKey}
        toolbarTitle={
          <ListToolbarTitle
            title={heading}
            count={
              <ListCount
                total={groups.length}
                label={plural(
                  t,
                  `${K}.networkCount`,
                  groups.length,
                  '1 network',
                  '{count} networks'
                )}
              />
            }
          />
        }
        beforeRows={
          <p className="text-meta" data-testid="decide-asked-hint">
            {t(
              `${K}.askedHint`,
              'Another organization announces these networks, so they get passive checks only and are never scanned as yours. If one is yours (your provider registers it under its name, or your organization uses another name), mark it Ours once.'
            )}
          </p>
        }
        mobileRow={(g, selection) => (
          <QueueCard
            data-testid="decide-network-card"
            title={<NetworkCell g={g} />}
            selection={selection}
            selectLabel={t(`${K}.selectNetwork`, 'Select {network}', {
              network: networkLabel(g),
            })}
            reason={<AddressesCell g={g} byAddress={byAddress} />}
            meta={[<SeenFrom key="seen" names={g.resolved_from ?? []} />]}
            actions={canAdd || canDecide ? decisions(g, 'compact') : undefined}
          />
        )}
      />
    </section>
  )
}

/** The AS number in bold, then the announcing organization cut with its tooltip. */
function NetworkCell({ g }: { g: EASMSuggestionGroup }) {
  const { t } = useTranslation()
  return (
    <div className="flex min-w-0 items-baseline gap-2" data-testid="decide-network-name">
      {g.asn ? <span className="shrink-0 font-medium">{g.asn}</span> : null}
      <TruncatedText
        value={g.org}
        label={t(`${K}.col.announcedBy`, 'Announced by')}
        className={g.asn ? 'min-w-0 text-muted-foreground' : 'min-w-0 font-medium'}
      />
    </div>
  )
}

/** The address count, opening the list in place (with the ports seen). */
function AddressesCell({
  g,
  byAddress,
}: {
  g: EASMSuggestionGroup
  byAddress: Map<string, EASMSuggestionAddress>
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const addrs = g.addresses ?? []
  const count = addrs.length
  return (
    <div className="min-w-0 space-y-1">
      <Button
        variant="ghost"
        size="sm"
        onClick={(e) => {
          e.stopPropagation()
          setOpen((o) => !o)
        }}
        aria-expanded={open}
        aria-label={
          open
            ? t(`${K}.hideAddresses`, 'Hide the addresses of {network}', {
                network: networkLabel(g),
              })
            : plural(
                t,
                `${K}.showAddressesOf`,
                count,
                'Show the address of {network}',
                'Show the {count} addresses of {network}',
                { network: networkLabel(g) }
              )
        }
      >
        {open ? <ChevronUp aria-hidden /> : <ChevronDown aria-hidden />}
        {plural(t, `${K}.count`, count, '1 address', '{count} addresses')}
      </Button>
      {open && (
        <ul className="space-y-0.5 ps-2" data-testid="decide-address-list">
          {addrs.map((a) => {
            const ports = byAddress.get(a)?.ports ?? []
            return (
              <li key={a} className="text-meta break-words">
                <code className="font-mono" data-testid="decide-address">
                  <BreakText>{a}</BreakText>
                </code>
                {ports.length > 0 && (
                  <span className="ms-2">
                    {t('attackSurface.decide.seenPorts', 'Open ports seen: {ports}', {
                      ports: ports.join(', '),
                    })}
                  </span>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

/** The names that resolve into the network: the first two as chips, then +N. */
function SeenFrom({ names }: { names: string[] }) {
  const { t } = useTranslation()
  if (names.length === 0) return <span className="text-muted-foreground">-</span>
  const shown = names.slice(0, SEEN_FROM_SHOWN)
  const rest = names.slice(SEEN_FROM_SHOWN)
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1" data-testid="decide-seen-from">
      {shown.map((n) => (
        <Badge key={n} variant="outline">
          <TruncatedText value={n} className="max-w-48" />
        </Badge>
      ))}
      {rest.length > 0 && (
        <Tooltip>
          <TooltipTrigger asChild>
            <Badge
              variant="outline"
              tabIndex={0}
              aria-label={t(`${K}.moreNames`, '{count} more: {names}', {
                count: rest.length,
                names: rest.join(', '),
              })}
            >
              {t(`${K}.moreCount`, '+{count}', { count: rest.length })}
            </Badge>
          </TooltipTrigger>
          <TooltipContent className="max-w-xs break-words">{rest.join(', ')}</TooltipContent>
        </Tooltip>
      )}
    </div>
  )
}
