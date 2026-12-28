'use client'

/**
 * The addresses card of the Decisions lens, grouped (research/425 §5.4-5.5):
 * the addresses the organization's in-scope names resolve to, one group per
 * network (its own prefix, a known network, else a /24 or /48 block) and the
 * shared ones by provider. One decision covers a group, a selection or every
 * waiting address, always after a dialog that lists exactly what changes.
 * "Is this network yours?" records the answer once for the whole network.
 *
 * Every list and group can be chosen in bulk: row and group checkboxes,
 * "Select all" (and every waiting address past the card's list), one "Add
 * selected (as ranges)" and one "Not ours". The server turns chosen addresses
 * next to each other into ranges that hold only those addresses. Safety is
 * in the confirmation: it names the network owners and counts, and leaves
 * third-party (shared, provider) addresses out unless the person ticks them
 * in. Where the network is unknown the card says whether the sensor lookup
 * is running, found nothing or failed (with a retry).
 *
 * The server checks every address, group and range against the caller's own
 * card (POST /easm/suggestions/addresses/*, /networks/*): this component never
 * decides what may be added. Every decision offers an Undo.
 */

import { useMemo, useState } from 'react'
import { ChevronDown, ChevronUp, Network } from 'lucide-react'
import { toast } from 'sonner'

import { GatedButton } from '@/features/shared/components/gated-button'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { UNDO_TOAST_MS } from '@/lib/undo-toast'
import type {
  EASMAddressAddResult,
  EASMSuggestionAddress,
  EASMSuggestionCard,
  EASMSuggestionGroup,
} from '@/lib/api/generated'
import { invalidateScopeCache } from '@/features/scope/api/use-scope-api'
import { decideAttribution } from '@/features/assets/api/triage-api'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  addCardAddresses,
  answerNetwork,
  rejectCardAddresses,
  removeNetworkSeed,
  removeScopeEntries,
  retryAddressLookup,
  undoDeclinedNetwork,
} from '../api/address-decisions-api'
import { refreshEASMSuggestions } from '../hooks/use-easm-suggestions'
import { BreakText } from '@/features/shared/components/break-text'
import { NETWORK_BULK_MAX, NetworkQuestionTable } from './easm-network-questions'

type TFn = ReturnType<typeof useTranslation>['t']

const K = 'attackSurface.decide.groups'

/** Kinds whose addresses wait or may be added in bulk. */
const OWN_KINDS = new Set(['own_prefix', 'own_network', 'network', 'block'])

function plural(t: TFn, key: string, count: number, one: string, other: string, vars = {}) {
  return count === 1
    ? t(`${key}.one`, one, { count, ...vars })
    : t(`${key}.other`, other, { count, ...vars })
}

/** The network a group stands for, as people read it. */
export function groupNetworkName(g: EASMSuggestionGroup): string {
  return [g.asn, g.org].filter(Boolean).join(' ')
}

/** The group's heading. */
export function groupTitle(t: TFn, g: EASMSuggestionGroup): string {
  const network = groupNetworkName(g)
  switch (g.kind) {
    case 'own_prefix':
      return t(`${K}.title.own_prefix`, 'Your prefix {prefix}', { prefix: g.prefix ?? '' })
    case 'own_network':
      return t(`${K}.title.own_network`, 'Your network {network}', { network })
    case 'network':
      return network
    case 'block':
      return t(`${K}.title.block`, '{prefix}, network not known yet', { prefix: g.prefix ?? '' })
    case 'other_network':
      return t(`${K}.title.other_network`, '{network}, announced by another organization', {
        network,
      })
    case 'declined':
      return t(`${K}.title.declined`, '{network}, you said it is not yours', { network })
    case 'shared_hosting':
      return t(`${K}.title.shared_hosting`, 'Shared hosting')
    default:
      return g.provider || t(`${K}.title.provider`, 'Shared provider network')
  }
}

/** One evidence chip: the signal and how many of the group's addresses carry it. */
export function evidenceText(t: TFn, id: string, count: number, total: number): string {
  const label = t(`${K}.evidence.${id}`, id)
  return count === total
    ? label
    : t(`${K}.evidenceCount`, '{label}: {count} of {total}', {
        label,
        count,
        total,
      })
}

/** One side of an add: what the person chose, as the server takes it. */
interface AddPlan {
  addresses: string[]
  groups: string[]
  ranges: string[]
  allWaiting: boolean
  /** The chosen addresses of third parties (shared, provider, declined). */
  sharedAddrs: string[]
  /** The chosen groups that are third parties'. */
  sharedGroups: string[]
  /** Network owners of the chosen addresses, with counts. */
  owners: { name: string; count: number; shared: boolean }[]
}

interface Pending {
  kind: 'add' | 'reject' | 'yes' | 'no'
  title: string
  desc: string
  /** A second sentence after desc (what a narrower decision leaves open). */
  note?: string
  confirm: string
  /** What changes, one line each. */
  items: string[]
  /** More lines than items lists (a selection past the card's list). */
  more?: number
  plan?: AddPlan
  run: (includeShared: boolean) => Promise<void>
}

/** The card's selection: addresses, or every waiting address (also past the list). */
interface Selection {
  addresses: string[]
  groups: string[]
  allWaiting: boolean
}

export function AddressGroupsCard({
  card,
  canAdd,
  canAnswerNetworks,
  onSnooze,
  limit,
  embedded = false,
}: {
  card: EASMSuggestionCard
  canAdd: boolean
  /** Access to all assets: "is this network yours?" is answered for everybody. */
  canAnswerNetworks: boolean
  onSnooze?: () => void
  /** The overview shows the first groups only. */
  limit?: number
  /**
   * Drawn in the Review page's pane, under the pane's own heading: no card
   * frame and no title of its own.
   */
  embedded?: boolean
}) {
  const { t } = useTranslation()
  const canDecide = useHasPermission(Permission.AssetsWrite)
  const canRemove = useHasPermission(Permission.ScopeDelete)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [allWaiting, setAllWaiting] = useState(false)
  const [pending, setPending] = useState<Pending | null>(null)
  const [includeShared, setIncludeShared] = useState(false)
  // Bumped after every decision: clears the network table's selection.
  const [decided, setDecided] = useState(0)

  const groups = useMemo(() => card.groups ?? [], [card.groups])
  const waiting = card.count ?? 0
  const own = useMemo(
    () =>
      groups
        .filter((g) => OWN_KINDS.has(g.kind ?? ''))
        .sort((a, b) => Number((b.waiting ?? 0) > 0) - Number((a.waiting ?? 0) > 0)),
    [groups]
  )
  const asked = useMemo(() => groups.filter((g) => g.kind === 'other_network'), [groups])
  const shared = groups.filter((g) => !OWN_KINDS.has(g.kind ?? '') && g.kind !== 'other_network')
  const byAddress = useMemo(() => {
    const m = new Map<string, EASMSuggestionAddress>()
    for (const list of [card.addresses, card.checked_addresses, card.shared_addresses]) {
      for (const a of list ?? []) if (a.address) m.set(a.address, a)
    }
    return m
  }, [card])
  const groupOf = useMemo(() => {
    const m = new Map<string, EASMSuggestionGroup>()
    for (const g of groups) for (const a of g.addresses ?? []) m.set(a, g)
    return m
  }, [groups])
  // Every address a person may decide on the card's own groups.
  const ownAddrs = useMemo(() => own.flatMap((g) => g.addresses ?? []), [own])
  const allOwnSelected = ownAddrs.length > 0 && ownAddrs.every((a) => selected.has(a))
  const someSelected = selected.size > 0
  const needYou = card.summary?.need_you ?? waiting

  const toggle = (addrs: string[], on: boolean) => {
    setAllWaiting(false)
    setSelected((prev) => {
      const next = new Set(prev)
      for (const a of addrs) {
        if (on) next.add(a)
        else next.delete(a)
      }
      return next
    })
  }

  const clear = () => {
    setSelected(new Set())
    setAllWaiting(false)
  }

  const done = async () => {
    clear()
    setDecided((n) => n + 1)
    await refreshEASMSuggestions()
  }

  const ownersOf = (addrs: string[]) => {
    const m = new Map<string, { name: string; count: number; shared: boolean }>()
    for (const a of addrs) {
      const g = groupOf.get(a)
      const name = g ? groupTitle(t, g) : a
      const cur = m.get(name) ?? { name, count: 0, shared: Boolean(g?.shared) }
      cur.count++
      m.set(name, cur)
    }
    return [...m.values()].sort((x, y) => y.count - x.count)
  }

  const planOf = (sel: Selection, ranges: string[] = []): AddPlan => {
    const sharedAddrs = sel.addresses.filter((a) => groupOf.get(a)?.shared)
    const sharedGroups = sel.groups.filter((k) => groups.find((g) => g.key === k)?.shared)
    const groupAddrs = sel.groups.flatMap((k) => groups.find((g) => g.key === k)?.addresses ?? [])
    const listed = sel.allWaiting
      ? (card.addresses ?? []).map((a) => a.address ?? '').filter(Boolean)
      : [...sel.addresses, ...groupAddrs]
    return {
      addresses: sel.addresses,
      groups: sel.groups,
      ranges,
      allWaiting: sel.allWaiting,
      sharedAddrs,
      sharedGroups,
      owners: ownersOf(Array.from(new Set(listed))),
    }
  }

  const reportAdd = (res: EASMAddressAddResult) => {
    const created = res.created ?? 0
    const ids = (res.items ?? []).filter((i) => i.result === 'created' && i.id).map((i) => i.id!)
    const parts: string[] = []
    if (created > 0)
      parts.push(plural(t, `${K}.added`, created, '1 added to scope', '{count} added to scope'))
    if ((res.pending ?? 0) > 0)
      parts.push(
        plural(
          t,
          `${K}.pendingApproval`,
          res.pending ?? 0,
          '1 waits for approval',
          '{count} wait for approval'
        )
      )
    if ((res.existing ?? 0) > 0)
      parts.push(t('scope.bulk.existing', '{count} already in scope', { count: res.existing ?? 0 }))
    if ((res.refused ?? 0) > 0)
      parts.push(t('scope.bulk.refused', '{count} refused', { count: res.refused ?? 0 }))
    const text = parts.join(', ')
    const undo =
      canRemove && ids.length > 0
        ? {
            label: t('attackSurface.decide.undo', 'Undo'),
            onClick: () =>
              void removeScopeEntries(ids)
                .then(async () => {
                  await invalidateScopeCache()
                  await refreshEASMSuggestions()
                })
                .catch((err) =>
                  toast.error(
                    getErrorMessage(err, t('attackSurface.decide.undoFailed', 'Undo failed'))
                  )
                ),
          }
        : undefined
    if ((res.refused ?? 0) > 0 && created === 0) toast.error(text)
    else toast.success(text, { duration: UNDO_TOAST_MS, action: undo })
  }

  const confirmAdd = (sel: Selection, title: string, ranges: string[] = [], note?: string) => {
    const plan = planOf(sel, ranges)
    const count = plan.owners.reduce((n, o) => n + o.count, 0)
    const total = sel.allWaiting ? needYou : count
    const items = [
      ...ranges,
      ...(sel.allWaiting
        ? (card.addresses ?? []).map((a) => a.address ?? '')
        : [
            ...sel.addresses,
            ...sel.groups.flatMap((k) => groups.find((g) => g.key === k)?.addresses ?? []),
          ]
      ).filter((a) => a && !ranges.some((r) => inRange(a, r))),
    ]
    setIncludeShared(false)
    setPending({
      kind: 'add',
      title,
      desc: t(
        `${K}.addDesc`,
        'Each line becomes a scope entry, so full scans may reach it on the next coverage pass. Addresses next to each other become one range, and a range holds only the addresses you chose. A name pointing at an address does not prove the address is yours. If your organization requires approval, the entries wait for your approvers. You can remove them on the Scope page.'
      ),
      note,
      confirm: t('scope.bulk.confirm', 'Add to scope'),
      items: Array.from(new Set(items)),
      more: Math.max(total - items.length, 0),
      plan,
      run: async (withShared) => {
        const shareSet = new Set(plan.sharedAddrs)
        const shareGroups = new Set(plan.sharedGroups)
        const res = await addCardAddresses(
          {
            addresses: withShared ? plan.addresses : plan.addresses.filter((a) => !shareSet.has(a)),
            groups: withShared ? plan.groups : plan.groups.filter((k) => !shareGroups.has(k)),
            allWaiting: plan.allWaiting,
          },
          plan.ranges,
          withShared && (plan.sharedAddrs.length > 0 || plan.sharedGroups.length > 0)
        )
        reportAdd(res)
        await invalidateScopeCache()
        await done()
      },
    })
  }

  const confirmReject = (sel: Selection, title?: string, note?: string) => {
    const groupAddrs = sel.groups.flatMap((k) => groups.find((g) => g.key === k)?.addresses ?? [])
    const listed = sel.allWaiting
      ? (card.addresses ?? []).map((a) => a.address ?? '').filter(Boolean)
      : Array.from(new Set([...sel.addresses, ...groupAddrs]))
    const total = sel.allWaiting ? needYou : listed.length
    setPending({
      kind: 'reject',
      title:
        title ??
        plural(
          t,
          'attackSurface.decide.notOursTitle',
          total,
          'Mark 1 address as not yours?',
          'Mark {count} addresses as not yours?'
        ),
      desc: t(
        'attackSurface.decide.notOursDesc',
        'They are never scanned or suggested again, until someone undoes it on the asset.'
      ),
      note,
      confirm: t('attackSurface.decide.notOurs', 'Not ours'),
      items: listed,
      more: Math.max(total - listed.length, 0),
      run: async () => {
        const res = await rejectCardAddresses(sel)
        const ids = res.asset_ids ?? []
        toast.success(
          plural(
            t,
            'attackSurface.decide.notOursDone',
            ids.length,
            '1 address marked not yours',
            '{count} addresses marked not yours'
          ),
          {
            duration: UNDO_TOAST_MS,
            action: {
              label: t('attackSurface.decide.undo', 'Undo'),
              onClick: () =>
                void decideAttribution(ids, 'automatic')
                  .then(() => refreshEASMSuggestions())
                  .catch((err) =>
                    toast.error(
                      getErrorMessage(err, t('attackSurface.decide.undoFailed', 'Undo failed'))
                    )
                  ),
            },
          }
        )
        await done()
      },
    })
  }

  const retryLookup = async (addrs: string[]) => {
    try {
      const res = await retryAddressLookup({ addresses: addrs, groups: [], allWaiting: false })
      toast.success(
        plural(
          t,
          `${K}.lookup.retried`,
          res.queued ?? 0,
          'The network lookup of 1 address runs again',
          'The network lookups of {count} addresses run again'
        )
      )
      await refreshEASMSuggestions()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t(`${K}.lookup.retryFailed`, 'The lookup could not be asked again'))
      )
    }
  }

  /** The undo of one "Ours" answer: the seed it recorded goes. */
  const undoOurs = (seedIds: string[]) =>
    canRemove && seedIds.length > 0
      ? {
          label: t('attackSurface.decide.undo', 'Undo'),
          onClick: () =>
            void Promise.all(seedIds.map((id) => removeNetworkSeed(id)))
              .then(() => refreshEASMSuggestions())
              .catch((err) =>
                toast.error(
                  getErrorMessage(err, t('attackSurface.decide.undoFailed', 'Undo failed'))
                )
              ),
        }
      : undefined

  /** The undo of "Not ours": the networks are asked again, their addresses wait again. */
  const undoNotOurs = (declinedIds: string[], assetIds: string[]) => ({
    label: t('attackSurface.decide.undo', 'Undo'),
    onClick: () =>
      void Promise.all([
        ...declinedIds.map((id) => undoDeclinedNetwork(id)),
        assetIds.length ? decideAttribution(assetIds, 'automatic') : Promise.resolve(),
      ])
        .then(() => refreshEASMSuggestions())
        .catch((err) =>
          toast.error(getErrorMessage(err, t('attackSurface.decide.undoFailed', 'Undo failed')))
        ),
  })

  /**
   * "Is this network yours?" for one network or a selection, after a dialog
   * that lists them. A selection sends the same one-network call per network,
   * one after the other (the first may ask the person to confirm their
   * sign-in; the rest reuse it), so each keeps its own checks, audit row and
   * undo. A partial failure says how many were saved.
   */
  const confirmNetworks = (gs: EASMSuggestionGroup[], ours: boolean) => {
    if (gs.length === 0) return
    if (gs.length > NETWORK_BULK_MAX) {
      toast.error(
        t(`${K}.tooMany`, 'Choose at most {max} networks at once', { max: NETWORK_BULK_MAX })
      )
      return
    }
    const one = gs.length === 1 ? gs[0] : undefined
    const network = one ? groupNetworkName(one) : ''
    const addrCount = gs.reduce((n, g) => n + (g.addresses?.length ?? 0), 0)
    setPending({
      kind: ours ? 'yes' : 'no',
      title: one
        ? ours
          ? t(`${K}.yesTitle`, 'Record {network} as your network?', { network })
          : t(`${K}.noTitle`, 'Mark {network} as not yours?', { network })
        : ours
          ? t(`${K}.yesTitleMany`, 'Record {count} networks as yours?', { count: gs.length })
          : t(`${K}.noTitleMany`, 'Mark {count} networks as not yours?', { count: gs.length }),
      desc: ours
        ? t(
            `${K}.yesDesc`,
            'Addresses in this network that your in-scope names resolve to, now and later, are added to scope automatically when the evidence is strong, through your approval rules. The others stay here with their evidence. You can remove it under Scope > Networks.'
          )
        : one
          ? plural(
              t,
              `${K}.noDesc`,
              addrCount,
              'Its address is marked not yours, and you are not asked about this network again.',
              'Its {count} addresses are marked not yours, and you are not asked about this network again.'
            )
          : t(
              `${K}.noDescMany`,
              'Their {count, plural, one {# address is} other {# addresses are}} marked not yours, and you are not asked about these networks again.',
              { count: addrCount }
            ),
      confirm: ours ? t(`${K}.ours`, 'Ours') : t(`${K}.notOursNetwork`, 'Not ours'),
      items: one ? (one.addresses ?? []) : gs.map(groupNetworkName),
      run: async () => {
        const seedIds: string[] = []
        const declinedIds: string[] = []
        const assetIds: string[] = []
        let added = 0
        let saved = 0
        let firstErr: unknown = null
        for (const g of gs) {
          try {
            const res = await answerNetwork(g.key ?? '', ours)
            saved++
            added += res.auto_added ?? 0
            if (res.seed_id) seedIds.push(res.seed_id)
            if (res.declined_id) declinedIds.push(res.declined_id)
            assetIds.push(...(res.rejected?.asset_ids ?? []))
          } catch (err) {
            firstErr ??= err
          }
        }
        if (saved === 0) throw firstErr
        const undo = ours ? undoOurs(seedIds) : undoNotOurs(declinedIds, assetIds)
        const text = ours
          ? added > 0
            ? plural(
                t,
                `${K}.yesDoneAdded`,
                added,
                'Network recorded; 1 entry added',
                'Network recorded; {count} entries added'
              )
            : saved === 1
              ? t(`${K}.yesDone`, 'Network recorded as yours')
              : t(`${K}.yesDoneMany`, '{count} networks recorded as yours', { count: saved })
          : saved === 1
            ? t(`${K}.noDone`, 'Network marked not yours')
            : t(`${K}.noDoneMany`, '{count} networks marked not yours', { count: saved })
        if (saved < gs.length) {
          toast.warning(
            t(`${K}.partial`, '{text}. {failed} of {total} could not be saved: {reason}', {
              text,
              failed: gs.length - saved,
              total: gs.length,
              reason: getErrorMessage(
                firstErr,
                t('attackSurface.decide.notOursFailed', 'Not saved')
              ),
            }),
            { duration: UNDO_TOAST_MS, action: undo }
          )
        } else {
          toast.success(text, { duration: UNDO_TOAST_MS, action: undo })
        }
        if (ours) await invalidateScopeCache()
        await done()
      },
    })
  }

  const onOurs = (gs: EASMSuggestionGroup[]) => confirmNetworks(gs, true)
  const onNotOurs = (gs: EASMSuggestionGroup[]) => confirmNetworks(gs, false)

  const undoDecline = async (id: string) => {
    try {
      await undoDeclinedNetwork(id)
      await refreshEASMSuggestions()
    } catch (err) {
      toast.error(getErrorMessage(err, t('attackSurface.decide.undoFailed', 'Undo failed')))
    }
  }

  const sel: Selection = { addresses: Array.from(selected), groups: [], allWaiting }
  const selCount = allWaiting ? needYou : selected.size
  const shownOwn = limit ? own.slice(0, limit) : own
  const addGroup = (g: EASMSuggestionGroup, note?: string) =>
    confirmAdd(
      { addresses: [], groups: [g.key ?? ''], allWaiting: false },
      g.range
        ? t(`${K}.addRangeTitle`, 'Add {range} to scope?', { range: g.range })
        : plural(
            t,
            `${K}.addGroupTitle`,
            g.addresses?.length ?? 0,
            'Add the address of {network}?',
            'Add all {count} addresses of {network}?',
            { network: groupTitle(t, g) }
          ),
      g.range && !g.shared ? [g.range] : [],
      note
    )
  const rejectGroup = (g: EASMSuggestionGroup, note?: string) =>
    confirmReject(
      { addresses: [], groups: [g.key ?? ''], allWaiting: false },
      plural(
        t,
        `${K}.notOursGroupTitle`,
        g.addresses?.length ?? 0,
        'Mark the address of {network} as not yours?',
        'Mark all {count} addresses of {network} as not yours?',
        { network: groupTitle(t, g) }
      ),
      note
    )
  const rowProps = {
    byAddress,
    selected,
    onToggle: toggle,
    canAdd,
    canDecide,
    canAnswerNetworks,
    onAddGroup: (g: EASMSuggestionGroup) => addGroup(g),
    onRejectGroup: (g: EASMSuggestionGroup) => rejectGroup(g),
    onNetwork: (g: EASMSuggestionGroup, ours: boolean) => confirmNetworks([g], ours),
    onRetry: retryLookup,
  }

  const summary = card.summary
  const summaryParts: string[] = []
  if (summary) {
    if ((summary.auto_added ?? 0) > 0)
      summaryParts.push(
        plural(
          t,
          `${K}.summary.autoAdded`,
          summary.auto_added ?? 0,
          '1 added automatically (yours)',
          '{count} added automatically (yours)'
        )
      )
    if ((summary.third_party ?? 0) > 0)
      summaryParts.push(
        plural(
          t,
          `${K}.summary.thirdParty`,
          summary.third_party ?? 0,
          '1 third-party (never scanned)',
          '{count} third-party (never scanned)'
        )
      )
    if ((summary.checked ?? 0) > 0)
      summaryParts.push(
        plural(
          t,
          `${K}.summary.checked`,
          summary.checked ?? 0,
          '1 gets low-impact checks',
          '{count} get low-impact checks'
        )
      )
    summaryParts.push(
      plural(t, `${K}.summary.needYou`, summary.need_you ?? 0, '1 needs you', '{count} need you')
    )
    if ((summary.looking_up ?? 0) > 0)
      summaryParts.push(
        plural(
          t,
          `${K}.summary.lookingUp`,
          summary.looking_up ?? 0,
          'network lookup running for 1',
          'network lookup running for {count}'
        )
      )
  }

  const askedSection = !limit && asked.length > 0 && (
    <NetworkQuestionTable
      groups={asked}
      byAddress={byAddress}
      resetKey={decided}
      canAdd={canAdd}
      canDecide={canDecide}
      canAnswer={canAnswerNetworks}
      onOurs={onOurs}
      onNotOurs={onNotOurs}
      onAddOnly={(g) =>
        addGroup(
          g,
          t(
            `${K}.addOnlyNote`,
            '{network} is not recorded as yours: addresses that join it later are asked about again.',
            { network: groupNetworkName(g) }
          )
        )
      }
      onRejectOnly={(g) =>
        rejectGroup(
          g,
          t(
            `${K}.rejectOnlyNote`,
            'The question about {network} stays open: addresses that join it later are asked about again.',
            { network: groupNetworkName(g) }
          )
        )
      }
    />
  )
  const sharedSection = !limit && (shared.length > 0 || (card.checked_count ?? 0) > 0) && (
    <section
      className="space-y-1"
      aria-labelledby="decide-shared-heading"
      data-testid="decide-no-decision"
    >
      <h3 id="decide-shared-heading" className="text-sm font-medium text-muted-foreground">
        {t(`${K}.sharedHeading`, 'No decision needed')}
      </h3>
      {(card.checked_count ?? 0) > 0 && (
        <p className="text-xs text-muted-foreground">
          {plural(
            t,
            'attackSurface.decide.noDecision.checked',
            card.checked_count ?? 0,
            '1 address already gets low-impact checks.',
            '{count} addresses already get low-impact checks.'
          )}
        </p>
      )}
      {shared.length > 0 && (
        <p className="text-xs text-muted-foreground" data-testid="decide-third-party-note">
          {t(
            `${K}.thirdPartyNote`,
            'Third-party addresses are never scanned as yours: they get passive checks only.'
          )}
        </p>
      )}
      {shared.length > 0 && (
        <ul className="divide-y rounded-md border" data-testid="decide-shared-groups">
          {shared.map((g) => (
            <GroupRow
              key={g.key}
              group={g}
              {...rowProps}
              onUndoDecline={canDecide ? undoDecline : undefined}
            />
          ))}
        </ul>
      )}
    </section>
  )

  const plan = pending?.plan
  const sharedChosen = plan
    ? plan.owners.filter((o) => o.shared).reduce((n, o) => n + o.count, 0)
    : 0
  const ownChosen =
    plan && (plan.allWaiting || plan.ranges.length > 0 || plan.owners.some((o) => !o.shared))
  const dialog = (
    <ConfirmDialog
      open={pending !== null}
      onOpenChange={(o) => !o && setPending(null)}
      title={pending?.title ?? ''}
      disabled={pending?.kind === 'add' && !ownChosen && !includeShared}
      desc={
        <div className="space-y-2">
          <p>{pending?.desc}</p>
          {pending?.note && <p data-testid="decide-confirm-note">{pending.note}</p>}
          {plan && plan.owners.length > 0 && (
            <ul className="space-y-0.5 text-sm" data-testid="decide-confirm-owners">
              {plan.owners.map((o) => (
                <li key={o.name} className={o.shared ? 'text-warning' : undefined}>
                  {o.shared
                    ? t(`${K}.ownerShared`, '{owner}: {count}, third party', {
                        owner: o.name,
                        count: o.count,
                      })
                    : t(`${K}.owner`, '{owner}: {count}', { owner: o.name, count: o.count })}
                </li>
              ))}
            </ul>
          )}
          {sharedChosen > 0 && (
            <label className="flex items-start gap-2 text-sm" data-testid="decide-include-shared">
              <Checkbox
                className="mt-0.5"
                checked={includeShared}
                onCheckedChange={(v) => setIncludeShared(v === true)}
              />
              <span>
                {plural(
                  t,
                  `${K}.includeShared`,
                  sharedChosen,
                  'Also add the third-party address. Other organizations use it too, and scanning it reaches them.',
                  'Also add the {count} third-party addresses. Other organizations use them too, and scanning them reaches them.'
                )}
              </span>
            </label>
          )}
          <ul
            className="max-h-56 space-y-0.5 overflow-auto rounded-md border px-3 py-2 font-mono text-xs"
            data-testid="decide-confirm-items"
          >
            {(pending?.items ?? []).map((i) => (
              <li
                key={i}
                className={
                  plan && (plan.sharedAddrs.includes(i) || groupOf.get(i)?.shared)
                    ? 'break-words text-warning'
                    : 'break-words'
                }
              >
                {i}
              </li>
            ))}
            {(pending?.more ?? 0) > 0 && (
              <li className="font-sans text-muted-foreground">
                {t('confirm.sampleMore', 'and {count} more', { count: pending?.more ?? 0 })}
              </li>
            )}
          </ul>
        </div>
      }
      confirmText={pending?.confirm}
      destructive={pending?.kind === 'reject' || pending?.kind === 'no'}
      handleConfirm={async () => {
        const p = pending
        if (!p) return
        try {
          await p.run(includeShared)
          setPending(null)
        } catch (err) {
          toast.error(getErrorMessage(err, t('attackSurface.decide.notOursFailed', 'Not saved')))
        }
      }}
    />
  )

  // Nothing waits: only the networks to ask about and the shared addresses,
  // quietly, without a card.
  if (waiting === 0) {
    if (limit || (!askedSection && !sharedSection)) return null
    return (
      <div className="space-y-3">
        {askedSection}
        {sharedSection}
        {dialog}
      </div>
    )
  }

  const Frame = embedded ? 'div' : Card
  const Head = embedded ? 'div' : CardHeader
  const Body = embedded ? 'div' : CardContent
  const Desc = embedded ? 'p' : CardDescription
  return (
    <Frame data-testid="decide-card-addresses" className={embedded ? 'space-y-3' : undefined}>
      <Head className={embedded ? 'space-y-1' : 'pb-3'}>
        {!embedded && (
          <CardTitle className="flex items-center gap-2">
            <Network className="h-4 w-4 text-muted-foreground" aria-hidden />
            {plural(
              t,
              'attackSurface.decide.addresses.title',
              needYou,
              '1 address your in-scope names resolve to',
              '{count} addresses your in-scope names resolve to'
            )}
          </CardTitle>
        )}
        <Desc className={embedded ? 'text-sm text-muted-foreground' : undefined}>
          {t(
            'attackSurface.decide.addresses.value',
            'Add them to scan every port of these addresses. Today only the names are scanned, so a service that answers on the address without a name is missed.'
          )}{' '}
          {t(
            'attackSurface.decide.addresses.caution',
            'A name never makes an address yours: it may be shared, or released and now used by someone else. Add only addresses you know are yours.'
          )}
        </Desc>
        {summaryParts.length > 0 && (
          <p className="text-sm" data-testid="decide-summary">
            {summaryParts.join(', ')}
          </p>
        )}
      </Head>
      <Body className="space-y-3">
        <div className="flex flex-wrap items-center gap-2" data-testid="decide-groups-toolbar">
          {ownAddrs.length > 0 && (
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={allOwnSelected ? true : someSelected ? 'indeterminate' : false}
                onCheckedChange={(v) => (v === true ? toggle(ownAddrs, true) : clear())}
                aria-label={t(`${K}.selectAll`, 'Select all')}
              />
              <span aria-hidden>{t(`${K}.selectAll`, 'Select all')}</span>
            </label>
          )}
          {selCount > 0 ? (
            <>
              <span className="text-sm font-medium" aria-live="polite">
                {plural(t, `${K}.selected`, selCount, '1 selected', '{count} selected')}
              </span>
              {canAdd && (
                <Button
                  size="sm"
                  onClick={() =>
                    confirmAdd(
                      sel,
                      plural(t, `${K}.addN`, selCount, 'Add 1 address', 'Add {count} addresses')
                    )
                  }
                >
                  {t(`${K}.addSelected`, 'Add selected (as ranges)')}
                </Button>
              )}
              {canDecide && (
                <Button size="sm" variant="outline" onClick={() => confirmReject(sel)}>
                  {t('attackSurface.decide.notOurs', 'Not ours')}
                </Button>
              )}
              <Button size="sm" variant="ghost" onClick={clear}>
                {t(`${K}.clear`, 'Clear selection')}
              </Button>
            </>
          ) : (
            onSnooze && (
              <Button size="sm" variant="outline" onClick={onSnooze}>
                {t('attackSurface.decide.notNow', 'Not now')}
              </Button>
            )
          )}
        </div>
        {card.truncated && allOwnSelected && (
          <p className="text-sm" role="status" data-testid="decide-select-all-matching">
            {allWaiting ? (
              <>
                {plural(
                  t,
                  `${K}.allWaitingSelected`,
                  needYou,
                  'The 1 waiting address is selected.',
                  'All {count} waiting addresses are selected.'
                )}{' '}
                <Button variant="link" size="sm" className="h-auto p-0" onClick={clear}>
                  {t(`${K}.clear`, 'Clear selection')}
                </Button>
              </>
            ) : (
              <>
                {plural(
                  t,
                  `${K}.pageSelected`,
                  ownAddrs.length,
                  'The 1 address listed here is selected.',
                  'The {count} addresses listed here are selected.'
                )}{' '}
                <Button
                  variant="link"
                  size="sm"
                  className="h-auto p-0"
                  onClick={() => setAllWaiting(true)}
                >
                  {plural(
                    t,
                    `${K}.selectAllWaiting`,
                    needYou,
                    'Select the 1 waiting address',
                    'Select all {count} waiting addresses'
                  )}
                </Button>
              </>
            )}
          </p>
        )}
        {!canAdd && waiting > 0 && (
          <p className="text-xs text-muted-foreground">
            {t(
              'attackSurface.decide.needsScopeWrite',
              'Adding to scope needs permission to edit scope.'
            )}
          </p>
        )}

        {shownOwn.length > 0 && (
          <ul className="divide-y rounded-md border" data-testid="decide-groups">
            {shownOwn.map((g) => (
              <GroupRow key={g.key} group={g} {...rowProps} />
            ))}
          </ul>
        )}
        {limit && own.length > limit && (
          <p className="text-xs text-muted-foreground">
            {plural(
              t,
              `${K}.moreGroups`,
              own.length - limit,
              '1 more group on the Decisions page',
              '{count} more groups on the Decisions page'
            )}
          </p>
        )}

        {askedSection}
        {sharedSection}
      </Body>
      {dialog}
    </Frame>
  )
}

/** Whether an IPv4 or IPv6 address lies inside a prefix (display only). */
export function inRange(addr: string, prefix: string): boolean {
  const [net, bitsRaw] = prefix.split('/')
  const bits = Number(bitsRaw)
  const a = toBits(addr)
  const n = toBits(net ?? '')
  if (!a || !n || a.length !== n.length || !Number.isFinite(bits)) return false
  return a.slice(0, bits) === n.slice(0, bits)
}

function toBits(ip: string): string | null {
  if (ip.includes('.') && !ip.includes(':')) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some((p) => !(p >= 0 && p <= 255))) return null
    return parts.map((p) => p.toString(2).padStart(8, '0')).join('')
  }
  if (!ip.includes(':')) return null
  const [head, tail] = ip.split('::')
  const h = head ? head.split(':') : []
  const tl = tail !== undefined && tail !== '' ? tail.split(':') : []
  const fill = tail !== undefined ? 8 - h.length - tl.length : 0
  const groups = [...h, ...Array(Math.max(fill, 0)).fill('0'), ...tl]
  if (groups.length !== 8) return null
  return groups
    .map((g) =>
      parseInt(g || '0', 16)
        .toString(2)
        .padStart(16, '0')
    )
    .join('')
}

/** How many of the addresses are in each network lookup state. */
function lookupCounts(addrs: string[], byAddress: Map<string, EASMSuggestionAddress>) {
  const out = { pending: 0, failed: 0, not_found: 0, source: 0, failedAddrs: [] as string[] }
  for (const a of addrs) {
    const s = byAddress.get(a)?.lookup?.state
    if (s === 'pending') out.pending++
    else if (s === 'not_found') out.not_found++
    else if (s === 'failed') {
      out.failed++
      if (byAddress.get(a)?.lookup?.reason === 'source_unavailable') out.source++
      out.failedAddrs.push(a)
    }
  }
  return out
}

function GroupRow({
  group: g,
  byAddress,
  selected,
  onToggle,
  canAdd,
  canDecide,
  onAddGroup,
  onRejectGroup,
  onNetwork,
  onRetry,
  onUndoDecline,
  canAnswerNetworks,
}: {
  group: EASMSuggestionGroup
  byAddress: Map<string, EASMSuggestionAddress>
  selected: Set<string>
  onToggle: (addrs: string[], on: boolean) => void
  canAdd: boolean
  canDecide: boolean
  onAddGroup: (g: EASMSuggestionGroup) => void
  onRejectGroup: (g: EASMSuggestionGroup) => void
  onNetwork: (g: EASMSuggestionGroup, ours: boolean) => void
  onRetry: (addrs: string[]) => void
  onUndoDecline?: (id: string) => void
  canAnswerNetworks: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const addrs = g.addresses ?? []
  const count = addrs.length
  const inSel = addrs.filter((a) => selected.has(a)).length
  const names = g.resolved_from ?? []
  const shownNames = names.slice(0, 3)
  const title = groupTitle(t, g)
  const lookups = lookupCounts(addrs, byAddress)
  const answerOff = t(
    'errors.NETWORK_NEEDS_FULL_ACCESS',
    'Saying whether a network is yours needs access to all assets.'
  )
  const hasLookup = lookups.pending + lookups.failed + lookups.not_found > 0
  return (
    <li className="space-y-2 px-3 py-3" data-testid="decide-group" data-kind={g.kind}>
      <div className="flex items-start gap-3">
        <Checkbox
          className="mt-0.5"
          checked={inSel === 0 ? false : inSel === count ? true : 'indeterminate'}
          onCheckedChange={(v) => onToggle(addrs, v === true)}
          aria-label={t(`${K}.selectGroup`, 'Select the addresses of {group}', { group: title })}
        />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
            <span className="break-words text-sm font-medium">
              <BreakText>{title}</BreakText>
            </span>
            <span className="text-xs text-muted-foreground">
              {plural(t, `${K}.count`, count, '1 address', '{count} addresses')}
            </span>
            {(g.checked ?? 0) > 0 && (g.waiting ?? 0) === 0 && (
              <span className="text-xs text-muted-foreground">
                {t(`${K}.alreadyChecked`, 'already get low-impact checks')}
              </span>
            )}
          </div>
          {names.length > 0 && (
            <p className="break-words text-xs text-muted-foreground">
              {names.length > shownNames.length
                ? t(`${K}.fromMore`, 'From {names} and {count} more', {
                    names: shownNames.join(', '),
                    count: names.length - shownNames.length,
                  })
                : t('attackSurface.decide.from', 'From {names}', { names: shownNames.join(', ') })}
            </p>
          )}
          {((g.evidence ?? []).length > 0 || g.kind === 'block') && (
            <div className="flex flex-wrap items-center gap-1" data-testid="decide-group-evidence">
              {g.kind === 'block' && !hasLookup && (
                <Badge
                  variant="outline"
                  className="h-auto whitespace-normal text-start text-warning"
                >
                  {t(`${K}.evidence.network_unknown`, 'No network data yet')}
                </Badge>
              )}
              {lookups.pending > 0 && (
                <Badge variant="outline" className="h-auto whitespace-normal text-start">
                  {plural(
                    t,
                    `${K}.lookup.pending`,
                    lookups.pending,
                    'Looking up the network',
                    'Looking up the network of {count}'
                  )}
                </Badge>
              )}
              {lookups.not_found > 0 && (
                <Badge variant="outline" className="h-auto whitespace-normal text-start">
                  {plural(
                    t,
                    `${K}.lookup.not_found`,
                    lookups.not_found,
                    'No routing data holds it',
                    'No routing data holds {count} of them'
                  )}
                </Badge>
              )}
              {lookups.failed > 0 && (
                <>
                  <Badge
                    variant="outline"
                    className="h-auto whitespace-normal text-start text-warning"
                  >
                    {lookups.source === lookups.failed
                      ? plural(
                          t,
                          `${K}.lookup.sourceUnavailable`,
                          lookups.failed,
                          'Network lookup failed (source unavailable)',
                          'Network lookup failed for {count} (source unavailable)'
                        )
                      : plural(
                          t,
                          `${K}.lookup.failed`,
                          lookups.failed,
                          'Network lookup failed',
                          'Network lookup failed for {count}'
                        )}
                  </Badge>
                  {canDecide && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7"
                      onClick={() => onRetry(lookups.failedAddrs)}
                    >
                      {t(`${K}.lookup.retry`, 'Retry lookup')}
                    </Button>
                  )}
                </>
              )}
              {(g.evidence ?? []).map((e) => (
                <Badge
                  key={e.id}
                  variant="outline"
                  className={
                    e.kind === 'blocker'
                      ? 'h-auto whitespace-normal text-start text-warning'
                      : 'h-auto whitespace-normal text-start'
                  }
                >
                  {evidenceText(t, e.id ?? '', e.count ?? 0, count)}
                </Badge>
              ))}
            </div>
          )}
          {g.ask_network && (
            <div
              className="flex flex-wrap items-center gap-2 pt-1"
              data-testid="decide-network-question"
            >
              <span className="text-sm">
                {t(`${K}.question`, 'Is {network} your network?', { network: groupNetworkName(g) })}
              </span>
              {canAdd && (
                <GatedButton
                  size="sm"
                  variant="outline"
                  allowed={canAnswerNetworks}
                  reason={answerOff}
                  onClick={() => onNetwork(g, true)}
                >
                  {t(`${K}.ours`, 'Ours')}
                </GatedButton>
              )}
              {canDecide && (
                <GatedButton
                  size="sm"
                  variant="outline"
                  allowed={canAnswerNetworks}
                  reason={answerOff}
                  onClick={() => onNetwork(g, false)}
                >
                  {t(`${K}.notOursNetwork`, 'Not ours')}
                </GatedButton>
              )}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            {canAdd && !g.shared && g.range && (
              <Button size="sm" onClick={() => onAddGroup(g)}>
                {t(`${K}.addRange`, 'Add range {range}', { range: g.range })}
              </Button>
            )}
            {canAdd && !g.shared && !g.range && (
              <Button size="sm" onClick={() => onAddGroup(g)}>
                {plural(
                  t,
                  `${K}.addAllGroup`,
                  count,
                  'Add 1 (as a range where possible)',
                  'Add all {count} (as ranges)'
                )}
              </Button>
            )}
            {canAdd && g.shared && g.kind !== 'declined' && (
              <Button size="sm" variant="outline" onClick={() => onAddGroup(g)}>
                {t(`${K}.addAnyway`, 'Add to scope anyway')}
              </Button>
            )}
            {/* A group that asks about its network answers "Not ours" there
                (it also marks these addresses); the addresses alone stay
                one tick and the selection's Not ours away. */}
            {canDecide && g.kind !== 'declined' && !g.ask_network && (
              <Button size="sm" variant="outline" onClick={() => onRejectGroup(g)}>
                {t('attackSurface.decide.notOurs', 'Not ours')}
              </Button>
            )}
            {g.kind === 'declined' && g.declined_id && onUndoDecline && (
              <GatedButton
                size="sm"
                variant="outline"
                allowed={canAnswerNetworks}
                reason={answerOff}
                onClick={() => onUndoDecline(g.declined_id!)}
              >
                {t(`${K}.askAgain`, 'Ask me again')}
              </GatedButton>
            )}
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setOpen((o) => !o)}
              aria-expanded={open}
            >
              {open ? (
                <ChevronUp className="h-4 w-4" aria-hidden />
              ) : (
                <ChevronDown className="h-4 w-4" aria-hidden />
              )}
              {open
                ? t('attackSurface.decide.hideList', 'Hide list')
                : plural(t, `${K}.show`, count, 'Show the address', 'Show {count} addresses')}
            </Button>
          </div>
        </div>
      </div>
      {open && (
        <ul className="ms-7 divide-y rounded-md border text-sm" data-testid="decide-address-list">
          {addrs.map((a) => {
            const item = byAddress.get(a)
            return (
              <li
                key={a}
                className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-center sm:gap-3"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <Checkbox
                    checked={selected.has(a)}
                    onCheckedChange={(v) => onToggle([a], v === true)}
                    aria-label={t(`${K}.selectOne`, 'Select {address}', { address: a })}
                  />
                  <code className="break-all font-mono text-xs" data-testid="decide-address">
                    {a}
                  </code>
                </div>
                {(item?.ports ?? []).length > 0 && (
                  <span className="text-xs text-muted-foreground">
                    {t('attackSurface.decide.seenPorts', 'Open ports seen: {ports}', {
                      ports: (item?.ports ?? []).join(', '),
                    })}
                  </span>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </li>
  )
}
