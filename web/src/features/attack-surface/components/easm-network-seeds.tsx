'use client'

/**
 * Scoping › Networks (RFC-082): AS numbers and organization names the
 * organization asserts are its own. Each is looked up in public routing data
 * (RIPEstat): an AS number lists the prefixes it announces, offered as CIDR
 * scope entries through the normal scope flow (approvals, step-up, platform
 * guardrails); an organization name lists the AS numbers registered to it.
 * A seed never authorizes a probe by itself. The review queue offers the
 * range around an address in a seeded network.
 */

import { useState } from 'react'
import { Loader2, Network, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DisabledReason } from '@/components/ui/disabled-reason'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState, ErrorState, RelativeTime } from '@/features/shared'
import { ScopeFixButtons } from '@/features/scope/components/scope-check-results'
import type { EASMNetworkSeed } from '@/lib/api/generated'
import { getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions, Permission } from '@/lib/permissions'
import {
  addNetworkSeed,
  deleteNetworkSeed,
  refreshNetworkSeed,
  useEASMNetworkSeeds,
} from '../hooks/use-easm-network-seeds'
import { useEASMSettings } from '../hooks/use-easm-settings'
import { BreakText } from '@/features/shared/components/break-text'
import { FormDialog, FormField, FormStack } from '@/features/shared/components/forms'
import { ListToolbar } from '@/features/shared/components/list-toolbar'
import { ListToolbarTitle } from '@/features/shared/components/list-title-row'
import { ToolbarAction } from '@/features/shared/components/toolbar-action'

type SeedKind = 'asn' | 'org_name'

/** When to read again after a lookup started in the background. */
const LOOKUP_SETTLE_MS = 6_000

/** How many prefixes a seed lists before "show all". */
const PREFIXES_SHOWN = 10

function SeedCard({
  seed,
  canWrite,
  canDelete,
  answerOff,
  onRemove,
  onChanged,
  onAddSeed,
}: {
  seed: EASMNetworkSeed
  canWrite: boolean
  canDelete: boolean
  /** Why adding and removing a network is off (no access to all assets). */
  answerOff?: string
  onRemove: (s: EASMNetworkSeed) => void
  onChanged: () => void
  onAddSeed: (asn: string) => void
}) {
  const { t } = useTranslation()
  const [all, setAll] = useState(false)
  const [busy, setBusy] = useState(false)
  const expanding = !seed.last_expanded_at
  const prefixes = seed.prefix_suggestions ?? []
  const shown = all ? prefixes : prefixes.slice(0, PREFIXES_SHOWN)

  const refresh = async () => {
    if (!seed.id) return
    setBusy(true)
    try {
      await refreshNetworkSeed(seed.id)
      toast.success(t('networkSeeds.refreshStarted', 'Refresh started'))
      onChanged()
      setTimeout(onChanged, LOOKUP_SETTLE_MS)
    } catch (e) {
      toast.error(getErrorMessage(e, t('networkSeeds.refreshFailed', 'Could not refresh the seed')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <article className="space-y-3 rounded-md border p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">
          {seed.kind === 'asn'
            ? t('networkSeeds.kindAsn', 'AS number')
            : t('networkSeeds.kindOrg', 'Organization')}
        </Badge>
        <span className="break-words font-medium">
          <BreakText>{seed.value}</BreakText>
        </span>
        {seed.holder && (
          <span className="break-words text-sm text-muted-foreground">{seed.holder}</span>
        )}
        {seed.label && <span className="text-xs text-muted-foreground">({seed.label})</span>}
        <span className="ms-auto flex items-center gap-1">
          {canWrite && (
            <Button
              size="icon-sm"
              variant="ghost"
              disabled={busy || expanding}
              onClick={() => void refresh()}
              aria-label={t('networkSeeds.refresh', 'Look up again')}
            >
              <RefreshCw className="h-4 w-4" aria-hidden />
            </Button>
          )}
          {canDelete && (
            <DisabledReason reason={answerOff}>
              <Button
                size="icon-sm"
                variant="ghost"
                disabled={!!answerOff}
                onClick={() => onRemove(seed)}
                aria-label={t('networkSeeds.remove', 'Remove {value}', { value: seed.value ?? '' })}
              >
                <Trash2 className="h-4 w-4" aria-hidden />
              </Button>
            </DisabledReason>
          )}
        </span>
      </div>

      <p className="text-xs text-muted-foreground">
        {expanding ? (
          <span className="inline-flex items-center gap-1">
            <Loader2 className="h-3 w-3 animate-spin" aria-hidden />
            {t('networkSeeds.expanding', 'Looking it up in public routing data…')}
          </span>
        ) : (
          <>
            {t('networkSeeds.lastLookup', 'Looked up')}{' '}
            <RelativeTime date={seed.last_expanded_at} />
          </>
        )}
        {seed.expand_error && (
          <span className="ms-2 text-destructive">
            {t('networkSeeds.lookupFailed', 'The last lookup failed; it is retried later.')}
          </span>
        )}
      </p>

      {seed.kind === 'asn' && seed.shared && (
        <p className="text-sm text-muted-foreground">
          {t(
            'networkSeeds.shared',
            'This network belongs to a cloud or CDN provider that serves many organizations. Its prefixes are not offered as scope entries; add your own addresses one by one.'
          )}
        </p>
      )}

      {seed.kind === 'asn' && !seed.shared && !expanding && (
        <div className="space-y-2">
          <p className="text-sm">
            {t('networkSeeds.prefixesTitle', '{count} announced prefixes', {
              count: prefixes.length,
            })}
          </p>
          {prefixes.length > 0 && (
            <ul className="divide-y rounded border">
              {shown.map((p) => (
                <li key={p.prefix} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                  <span className="font-mono">{p.prefix}</span>
                  {p.allowed ? (
                    canWrite && (
                      <span className="ms-auto">
                        <ScopeFixButtons
                          fixes={[{ action: 'add_entry', target_type: 'cidr', pattern: p.prefix }]}
                          onApplied={onChanged}
                        />
                      </span>
                    )
                  ) : (
                    <Badge variant="secondary" className="ms-auto">
                      {p.refusal === 'CIDR_TOO_LARGE'
                        ? t('networkSeeds.tooLarge', 'Larger than the platform allows')
                        : t('networkSeeds.refused', 'Not allowed by the platform')}
                    </Badge>
                  )}
                </li>
              ))}
            </ul>
          )}
          {prefixes.length > PREFIXES_SHOWN && (
            <Button size="sm" variant="link" className="px-0" onClick={() => setAll(!all)}>
              {all
                ? t('networkSeeds.showFewer', 'Show fewer')
                : t('networkSeeds.showAll', 'Show all {count}', { count: prefixes.length })}
            </Button>
          )}
        </div>
      )}

      {seed.kind === 'org_name' && !expanding && (
        <div className="space-y-2">
          <p className="text-sm">
            {(seed.suggestions ?? []).length > 0
              ? t('networkSeeds.asnsTitle', 'AS numbers registered to this name')
              : t('networkSeeds.noAsns', 'No AS number is registered to this name.')}
          </p>
          <ul className="space-y-1">
            {(seed.suggestions ?? []).map((s) => (
              <li key={s.asn} className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-mono">{s.asn}</span>
                <span className="break-words text-muted-foreground">{s.description}</span>
                {canWrite && s.asn && (
                  <span className="ms-auto">
                    <DisabledReason reason={answerOff}>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 px-2 text-xs"
                        disabled={!!answerOff}
                        onClick={() => onAddSeed(s.asn!)}
                      >
                        {t('networkSeeds.addAsn', 'Add as AS seed')}
                      </Button>
                    </DisabledReason>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </article>
  )
}

/**
 * The add surface of the Networks list (a dialog, a bottom sheet on a phone):
 * the kind and the value, each under its label.
 */
function AddNetworkSeedDialog({
  open,
  onOpenChange,
  onAdd,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onAdd: (kind: SeedKind, value: string) => Promise<void>
}) {
  const { t } = useTranslation()
  const [kind, setKind] = useState<SeedKind>('asn')
  const [value, setValue] = useState('')
  const [valueError, setValueError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    if (!value.trim()) {
      setValueError(t('networkSeeds.valueRequired', 'Enter an AS number or an organization name.'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onAdd(kind, value)
      onOpenChange(false)
    } catch (e) {
      setError(getErrorMessage(e, t('networkSeeds.addFailed', 'Could not add the seed')))
    } finally {
      setSaving(false)
    }
  }
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('networkSeeds.addTitle', 'Add a network starting point')}
      description={t(
        'networkSeeds.addDescription',
        'It is looked up in public routing data (RIPEstat; the value is sent there).'
      )}
      submitLabel={t('networkSeeds.add', 'Add seed')}
      onSubmit={() => void submit()}
      submitting={saving}
      error={error}
      dirty={value.trim() !== ''}
    >
      <FormStack>
        <FormField label={t('networkSeeds.kind', 'Kind')} required={false}>
          <Select value={kind} onValueChange={(v) => setKind(v as SeedKind)}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="asn">{t('networkSeeds.kindAsn', 'AS number')}</SelectItem>
              <SelectItem value="org_name">{t('networkSeeds.kindOrg', 'Organization')}</SelectItem>
            </SelectContent>
          </Select>
        </FormField>
        <FormField
          label={
            kind === 'asn'
              ? t('networkSeeds.kindAsn', 'AS number')
              : t('networkSeeds.orgValue', 'Organization name')
          }
          error={valueError}
        >
          <Input
            value={value}
            maxLength={200}
            autoComplete="off"
            placeholder={
              kind === 'asn'
                ? t('networkSeeds.asnPlaceholder', 'AS64500')
                : t('networkSeeds.orgPlaceholder', 'Example Corporation')
            }
            onChange={(e) => {
              setValue(e.target.value)
              setValueError(null)
            }}
          />
        </FormField>
      </FormStack>
    </FormDialog>
  )
}

export function EASMNetworkSeedsPanel() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canWrite = can(Permission.ScopeWrite)
  const canDelete = can(Permission.ScopeDelete)
  const { seeds, max, canAnswer, error, isLoading, mutate } = useEASMNetworkSeeds()
  const { settings } = useEASMSettings()
  const answerOff = canAnswer
    ? undefined
    : t(
        'errors.NETWORK_NEEDS_FULL_ACCESS',
        'Saying whether a network is yours needs access to all assets.'
      )
  const lookupsOff = settings?.network_lookups_enabled === false
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<EASMNetworkSeed | null>(null)

  if (error) {
    return (
      <ErrorState
        title={t('networkSeeds.errorTitle', 'network seeds')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  // Adds a seed; a failure is thrown to the caller (the add surface shows it
  // in place, a seed card's "Add as seed" as a toast).
  const addSeed = async (k: SeedKind, v: string) => {
    await addNetworkSeed(k, v.trim())
    toast.success(t('networkSeeds.added', 'Seed added; looking it up'))
    void mutate()
    // The lookup runs in the background: read once more when it is likely done.
    setTimeout(() => void mutate(), LOOKUP_SETTLE_MS)
  }
  const add = async (k: SeedKind, v: string) => {
    if (!v.trim()) return
    try {
      await addSeed(k, v)
    } catch (e) {
      toast.error(getErrorMessage(e, t('networkSeeds.addFailed', 'Could not add the seed')))
    }
  }

  const remove = async () => {
    if (!removing?.id) return
    try {
      await deleteNetworkSeed(removing.id)
      toast.success(t('networkSeeds.removed', 'Seed removed'))
      setRemoving(null)
      void mutate()
    } catch (e) {
      toast.error(getErrorMessage(e, t('networkSeeds.removeFailed', 'Could not remove the seed')))
    }
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        {t(
          'networkSeeds.intro',
          'AS numbers and organization names that are yours. Each is looked up in public routing data (RIPEstat; the value is sent there): an AS number lists the address ranges it announces, which you can add as scope entries; an organization name lists the AS numbers registered to it.'
        )}
      </p>
      {lookupsOff && (
        <p className="rounded-md border p-3 text-sm">
          {t(
            'networkSeeds.lookupsOff',
            'Lookups in public routing data are turned off for your organization (Attack surface › Monitoring). Seeds are kept but not looked up.'
          )}
        </p>
      )}
      {canWrite && seeds.length >= max && (
        <p className="text-sm text-muted-foreground">
          {t(
            'networkSeeds.limitReached',
            'You have reached the limit of {max, plural, one {# seed} other {# seeds}}. Remove one to add another.',
            { max }
          )}
        </p>
      )}
      {/* One toolbar (owner 2026-11-30): the list's name and its add action.
          The seed is typed in the add surface, under its labels. */}
      <ListToolbar
        title={<ListToolbarTitle title={t('networkSeeds.listTitle', 'Network starting points')} />}
        end={
          canWrite ? (
            <DisabledReason reason={answerOff}>
              <ToolbarAction
                primary
                icon={Plus}
                label={t('networkSeeds.add', 'Add seed')}
                disabled={!!answerOff || seeds.length >= max}
                onClick={() => setAdding(true)}
              />
            </DisabledReason>
          ) : undefined
        }
      />
      {!isLoading && seeds.length === 0 ? (
        <EmptyState
          icon={Network}
          title={t('networkSeeds.emptyTitle', 'No network seeds')}
          description={t(
            'networkSeeds.empty',
            'Add your AS numbers or your organization name to find the address ranges that are yours.'
          )}
        />
      ) : (
        <div className="space-y-3">
          {seeds.map((s) => (
            <SeedCard
              key={s.id}
              seed={s}
              canWrite={canWrite}
              canDelete={canDelete}
              answerOff={answerOff}
              onRemove={setRemoving}
              onChanged={() => void mutate()}
              onAddSeed={(asn) => void add('asn', asn)}
            />
          ))}
        </div>
      )}
      <AddNetworkSeedDialog
        key={adding ? 'open' : 'closed'}
        open={adding}
        onOpenChange={setAdding}
        onAdd={addSeed}
      />
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={t('networkSeeds.removeTitle', 'Remove the seed {value}?', {
          value: removing?.value ?? '',
        })}
        desc={t(
          'networkSeeds.removeDesc',
          'Scope entries you added from it stay. Addresses in this network no longer get the range offered in the review queue.'
        )}
        confirmText={t('confirm.remove', 'Remove')}
        destructive
        handleConfirm={() => void remove()}
      />
    </div>
  )
}
