'use client'

/**
 * The pairing steps the "Add sensor" panel uses (api docs/rfcs/RFC-052 §4):
 * the sensor creates its own key and the administrator never handles a
 * secret.
 *
 * - EnterCodePanel: the code the sensor printed, from its link or typed;
 *   the administrator looks it up.
 * - PairingReview: who, where and from where, the fingerprint pick and the
 *   approval form; one component for the Add sensor dialog, the activate
 *   page and the enrollment-token approvals.
 *
 * Approval binds the sensor's key to this organization. The administrator
 * picks the fingerprint the host shows out of three (the API checks the pick
 * and closes the request on a wrong one) and re-authenticates; the new
 * sensor starts at trust level New.
 *
 * Against approving someone else's sensor (a code sent by email or chat),
 * the review names the organization the sensor joins and sends its id with
 * the approval (the API refuses it after a switch of organization), warns
 * on the path where the sensor showed the code, and shows the request's
 * address next to the approver's own.
 */

import { useEffect, useEffectEvent, useId, useMemo, useRef, useState } from 'react'
import { AlertTriangle, Check, ChevronDown, Loader2, ShieldAlert } from 'lucide-react'
import { toast } from 'sonner'

import { TOTP_CODE_LENGTH, VerificationCodeInput } from '@/components/security'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SignalChip } from '@/components/ui/signal-chip'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { KeyValueList } from '@/features/shared/components/text-layout'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { useNow } from '@/hooks/use-now'
import { reportBulkResult } from '@/features/scope/components/add-to-scope-action'
import { createScopeTargetsBulk, invalidateScopeCache } from '@/features/scope/api/use-scope-api'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useScanZones } from '@/lib/api/scan-zone-hooks'
import { formatRelative } from '@/lib/format-date'
import { invalidateSensorsCache } from '@/lib/api/sensor-hooks'
import {
  approvePairing,
  lookupPairing,
  rejectPairing,
  type SensorPairingView,
} from '@/lib/api/sensor-pairing-hooks'
import type { SensorPosition, SensorType } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'

import {
  DEFAULT_GRANT_PROFILE,
  INTERNAL_SCANNER_PROFILE,
  GRANT_PROFILES,
  PAIRING_CODE_LENGTH,
  PARAMETERISED_PROFILES,
  PURPOSE_PROPOSALS,
  TRUSTABLE_AT_APPROVAL,
  ZONE_PROFILES,
  formatCountdown,
  formatRequestAge,
  grantProfileValue,
  normalizePairingCode,
  isRangesError,
  isReplacedError,
  pairingErrorMessage,
  secondsUntil,
  splitSas,
  scopeTargetTypeOf,
  stepUpMethodOf,
  validIntegrationName,
  type PairingPurpose,
} from '../lib/pairing'
import { StepActions } from './sensor-dialog-body'
import { Fold } from './sensor-fold'
import { HintedCheckbox, parseRangeList } from './sensor-install-purpose'
import { SensorPositionField } from './sensor-position-field'
import { ToggleChip } from './toggle-chip'

/** The product of a scanning sensor (sensor.DefaultProduct on the server). */
const SCANNING_SENSOR = 'openctemio-sensor'

const SENSOR_TYPES: { value: SensorType; labelKey: string }[] = [
  { value: 'worker', labelKey: 'sensors.pair.type.worker' },
  { value: 'collector', labelKey: 'sensors.pair.type.collector' },
  { value: 'sensor', labelKey: 'sensors.pair.type.sensor' },
]

// ---------------------------------------------------------------------------
// Enter code (the sensor printed it)
// ---------------------------------------------------------------------------

export function EnterCodePanel({
  onApproved,
  onClose,
  initialCode,
  inDialog,
  onFound,
  purpose,
}: {
  onApproved: (v: SensorPairingView) => void
  onClose: () => void
  /** The code from the sensor's link: looked up once, never approved on load. */
  initialCode?: string
  /**
   * Under the install command (Add sensor): the person is setting up the host
   * right now, so the phishing warning waits for the review.
   */
  inDialog?: boolean
  /** A request was found (its review shows) or is gone again. */
  onFound?: (found: boolean) => void
  /** What the setup page that led here is for: preselects the role only. */
  purpose?: PairingPurpose
}) {
  const { t } = useTranslation()
  const inputId = useId()
  const [input, setInput] = useState(initialCode ?? '')
  const [code, setCode] = useState<string | null>(null)
  const [view, setView] = useState<SensorPairingView | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const find = async (typed: string = input) => {
    if (busy) return
    setError(null)
    if (typed.trim() === '') {
      // Find stays enabled: an empty code is said under the field.
      setError(t('sensors.pair.codeRequired', 'Enter the code your sensor printed.'))
      return
    }
    const norm = normalizePairingCode(typed)
    if (!norm) {
      // Same answer as an unknown code: the shape of a code is no secret,
      // but one message for every miss keeps the UI honest about it.
      setError(t('sensors.pair.notFound'))
      return
    }
    setBusy(true)
    try {
      const v = await lookupPairing(norm)
      setCode(norm)
      setView(v)
      onFound?.(true)
    } catch (err) {
      setView(null)
      setError(pairingErrorMessage(err, t('sensors.pair.err.lookup'), t))
    } finally {
      setBusy(false)
    }
  }

  // The link's code is looked up once (a lookup counts toward the per-user
  // lockout, so never on every render).
  const looked = useRef(false)
  const lookUpLinkCode = useEffectEvent((typed: string) => {
    void find(typed)
  })
  useEffect(() => {
    if (looked.current || !initialCode) return
    looked.current = true
    lookUpLinkCode(initialCode)
  }, [initialCode])

  if (view && code) {
    return (
      <PairingReview
        view={view}
        code={code}
        purpose={purpose}
        onApproved={onApproved}
        onDone={onClose}
        onNewCode={() => {
          setView(null)
          setCode(null)
          setInput('')
          onFound?.(false)
        }}
        onRefresh={async () => {
          try {
            setView(await lookupPairing(code))
          } catch (err) {
            setView(null)
            onFound?.(false)
            setError(pairingErrorMessage(err, t('sensors.pair.err.lookup'), t))
          }
        }}
      />
    )
  }

  return (
    <form
      method="post"
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault()
        void find()
      }}
    >
      {!inDialog && <PhishingWarning />}
      <p className="text-sm text-muted-foreground">
        {inDialog ? t('sensors.short.enterHelp') : t('sensors.pair.codeHelp')}
      </p>
      <VerificationCodeInput
        id={inputId}
        label={t('sensors.pair.codeLabel')}
        mode="alphanumeric"
        length={PAIRING_CODE_LENGTH}
        groups={[4, 4]}
        // i18n-ok: an example pairing code
        placeholder="K7QM-4ZTD"
        value={input}
        onChange={setInput}
        onComplete={(c) => void find(c)}
        disabled={busy}
        error={error}
      />
      {/* Find sits under the code it acts on, not at the far edge of the card. */}
      <div className="flex">
        <Button type="submit" disabled={busy}>
          {busy && <Loader2 className="h-4 w-4 animate-spin" />}
          {t('sensors.pair.find')}
        </Button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------------------
// Review and approve
// ---------------------------------------------------------------------------

/** Approve only a sensor you started: the code path a phisher can use. */
function PhishingWarning() {
  const { t } = useTranslation()
  return (
    <Alert role="note" data-testid="pairing-phishing-warning">
      <ShieldAlert className="h-4 w-4" />
      <AlertTitle>{t('sensors.pair.phish.title')}</AlertTitle>
      <AlertDescription>{t('sensors.pair.phish.body')}</AlertDescription>
    </Alert>
  )
}

/**
 * The organization an approval binds the sensor to, as the API states it;
 * null when the page now shows another organization (the approval would be
 * refused).
 */
function useApprovalOrganization(view: SensorPairingView) {
  const { currentTenant } = useTenant()
  const id = view.organization_id ?? ''
  const mismatch = !!id && !!currentTenant && currentTenant.id !== id
  const name = view.organization_name || (currentTenant?.id === id ? currentTenant?.name : '') || ''
  return { id, name, mismatch }
}

function OrganizationMismatch({ view }: { view: SensorPairingView }) {
  const { t } = useTranslation()
  const org = useApprovalOrganization(view)
  if (org.id && org.mismatch) {
    return (
      <Alert variant="destructive" data-testid="pairing-org-mismatch">
        <AlertTriangle className="h-4 w-4" />
        <AlertTitle>{t('sensors.pair.org.mismatchTitle')}</AlertTitle>
        <AlertDescription>{t('sensors.pair.org.mismatchBody')}</AlertDescription>
      </Alert>
    )
  }
  return null
}

/** Under the question, always in sight: whom it joins, and whose sensor to approve. */
function ReviewNotes({ view }: { view: SensorPairingView }) {
  const { t } = useTranslation()
  const org = useApprovalOrganization(view)
  return (
    <div className="space-y-1 text-sm">
      {org.id && !org.mismatch && (
        <p data-testid="pairing-organization">
          {t('sensors.pair.org.title', undefined, { name: org.name || org.id })}
        </p>
      )}
      {view.mode === 'forward' && (
        <p data-testid="pairing-phishing-warning">{t('sensors.pair.phish.line')}</p>
      )}
    </div>
  )
}

/** The request's address with its network class and known provider. */
function sourceLabel(view: SensorPairingView, t: (key: string) => string): string | undefined {
  if (!view.source_ip) return undefined
  const notes = [
    view.source_network ? t(`sensors.pair.fact.network.${view.source_network}`) : '',
    view.source_provider ?? '',
  ].filter(Boolean)
  if (view.approver_ip && view.approver_ip === view.source_ip) {
    notes.push(t('sensors.pair.fact.sameAsYou'))
  }
  return notes.length ? `${view.source_ip} (${notes.join(', ')})` : view.source_ip
}

/** "512 · tiger · violet · anchor" read out as "512, tiger, violet, anchor". */
function spokenFingerprint(sas: string): string {
  const parts = splitSas(sas)
  return parts ? [parts.number, ...parts.words].join(', ') : sas
}

/** "512 · tiger · violet · anchor" as the sensor prints it, one part per span. */
function FingerprintText({ sas }: { sas: string }) {
  const parts = splitSas(sas)
  if (!parts) return <span className="font-mono">{sas}</span>
  return (
    <span className="flex flex-wrap items-baseline gap-x-2 font-mono tabular-nums text-section">
      <span>{parts.number}</span>
      {parts.words.map((w) => (
        <span key={w}>{w}</span>
      ))}
    </span>
  )
}

/**
 * Pick the fingerprint the host shows: three choices, one of them the
 * sensor's. A pick needs the host's screen; a tick box does not.
 */
export function FingerprintPicker({
  choices,
  value,
  onChange,
  disabled,
}: {
  choices: string[]
  value: string
  onChange: (v: string) => void
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const labelId = useId()
  return (
    <fieldset className="space-y-2" data-testid="pairing-fingerprint-picker">
      <legend id={labelId} className="text-sm font-medium">
        {t('sensors.pair.pick.title')}
      </legend>
      <p className="text-xs text-muted-foreground">{t('sensors.pair.pick.help')}</p>
      <div role="radiogroup" aria-labelledby={labelId} className="grid gap-2">
        {choices.map((c) => {
          const on = value === c
          return (
            <button
              key={c}
              type="button"
              role="radio"
              aria-checked={on}
              aria-label={spokenFingerprint(c)}
              disabled={disabled}
              onClick={() => onChange(c)}
              className={cn(
                'flex min-h-11 w-full items-center gap-3 rounded-lg border px-3 py-2 text-start transition-colors',
                'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60',
                on ? 'border-primary bg-primary/5' : 'hover:bg-muted/40'
              )}
            >
              <span
                aria-hidden
                className={cn(
                  'grid size-4 shrink-0 place-items-center rounded-full border',
                  on && 'border-primary'
                )}
              >
                {on && <span className="size-2 rounded-full bg-primary" />}
              </span>
              <FingerprintText sas={c} />
            </button>
          )
        })}
      </div>
    </fieldset>
  )
}

/** The name and role an approval starts with. */
export interface ApprovalPreset {
  name?: string
  profile?: string
  integration?: string
}

export function PairingReview({
  view,
  code,
  onApproved,
  onDone,
  onRefresh,
  onNewCode,
  onReplaced,
  askedAgain,
  defaultRanges,
  preset,
  purpose,
}: {
  view: SensorPairingView
  code?: string
  onApproved: (v: SensorPairingView) => void
  onDone: () => void
  /** The sensor asked again, so this request is over: load the newer one. */
  onReplaced?: () => void
  /** `view` took the place of the request the person was reviewing. */
  askedAgain?: boolean
  /** Back to the code field, after this request was closed. */
  onNewCode?: () => void
  onRefresh?: () => Promise<void>
  /** The networks the person named before the install command (Add sensor). */
  defaultRanges?: string[]
  /** What the caller opened the pairing for: it prefills the approval. */
  preset?: ApprovalPreset
  purpose?: PairingPurpose
}) {
  const { t } = useTranslation()
  const now = useNow(1000)
  const left = secondsUntil(view.expires_at, now)
  const facts = view.host_facts ?? {}
  const org = useApprovalOrganization(view)
  const ready = !!view.sas && view.status === 'pending' && left > 0 && !org.mismatch
  // The pick sits first, under the warnings: "the host shows X, pick X" is
  // the one thing every approver must do; the facts below it are the check.
  // It belongs to the request it was made for: when `view` becomes a newer
  // request of the sensor, nothing is picked.
  const [picked, setPicked] = useState<{ request?: string; text: string } | null>(null)
  const pick = picked && picked.request === view.id ? picked.text : ''
  // A wrong pick closed the request on the server: only what happened and the
  // way on are left, nothing to submit.
  const [closed, setClosed] = useState<string | null>(null)
  const closedRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (closed) closedRef.current?.focus()
  }, [closed])
  const choices = view.fingerprint_choices ?? []

  if (closed) {
    return (
      <div ref={closedRef} tabIndex={-1} className="space-y-4 outline-none">
        <Alert variant="destructive" data-testid="pairing-closed">
          <AlertTriangle className="h-4 w-4" />
          <AlertDescription>{closed}</AlertDescription>
        </Alert>
        <Button type="button" onClick={onNewCode ?? onDone}>
          {onNewCode ? t('sensors.pair.enterNewCode') : t('common.close')}
        </Button>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {askedAgain && <AskedAgain key={view.id} />}
      <OrganizationMismatch view={view} />
      {view.min_sensor_version && (
        <Alert variant="destructive" data-testid="pairing-old-version">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>
            {t('sensors.pair.oldVersion.title', undefined, {
              version: view.host_facts?.sensor_version ?? '',
              min: view.min_sensor_version,
            })}
          </AlertTitle>
          <AlertDescription>{t('sensors.pair.oldVersion.body')}</AlertDescription>
        </Alert>
      )}
      {view.repair_sensor_name && (
        <Alert variant="destructive">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>
            {t('sensors.pair.repairTitle', undefined, { name: view.repair_sensor_name })}
          </AlertTitle>
          <AlertDescription>{t('sensors.pair.repairBody')}</AlertDescription>
        </Alert>
      )}
      {view.repair_sensor_id && <RepairComparison view={view} />}

      {ready && choices.length > 0 && (
        <FingerprintPicker
          choices={choices}
          value={pick}
          onChange={(sas) => setPicked({ request: view.id, text: sas })}
        />
      )}
      <ReviewNotes view={view} />

      {!view.sas && (
        <div className="flex items-center justify-between gap-2 rounded-lg border p-4 text-sm">
          <span className="text-muted-foreground">{t('sensors.pair.noHandshake')}</span>
          {onRefresh && (
            <Button variant="outline" size="sm" onClick={() => void onRefresh()}>
              {t('sensors.pair.refresh')}
            </Button>
          )}
        </div>
      )}

      <KeyValueList
        items={[
          { key: 'hostname', label: t('sensors.pair.fact.hostname'), value: facts.hostname },
          {
            key: 'from',
            label: t('sensors.pair.fact.requestedFrom'),
            value: sourceLabel(view, t),
          },
        ].filter((i) => !!i.value)}
      />
      <Fold title={t('sensors.pair.details')}>
        <KeyValueList
          items={[
            {
              key: 'system',
              label: t('sensors.pair.fact.system'),
              value: [facts.os, facts.arch].filter(Boolean).join(' / '),
            },
            { key: 'product', label: t('sensors.pair.fact.product'), value: facts.product },
            {
              key: 'version',
              label: t('sensors.pair.fact.version'),
              value: facts.sensor_version,
            },
            { key: 'sdk', label: t('sensors.pair.fact.sdkVersion'), value: facts.sdk_version },
            {
              key: 'approver',
              label: t('sensors.pair.fact.yourAddress'),
              value: view.approver_ip,
            },
            {
              key: 'requested',
              label: t('sensors.pair.fact.requested'),
              value: view.created_at ? formatRequestAge(view.created_at, now, t) : undefined,
            },
            {
              key: 'key',
              label: t('sensors.pair.fact.keyFingerprint'),
              value: view.key_fingerprint,
              token: true,
            },
            {
              key: 'expires',
              label: t('sensors.pair.fact.expiresIn'),
              value: left > 0 ? formatCountdown(left) : t('sensors.pair.fact.expired'),
            },
          ].filter((i) => !!i.value)}
        />
        <p className="text-xs text-muted-foreground">{t('sensors.pair.factsNote')}</p>
        <p className="text-xs text-muted-foreground" data-testid="pairing-scope-note">
          {t('sensors.pair.scopeNote')}
        </p>
      </Fold>

      {ready ? (
        <ApprovalForm
          view={view}
          code={code}
          pick={pick}
          onClosed={setClosed}
          onReplaced={onReplaced}
          onApproved={onApproved}
          onRejected={onDone}
          defaultRanges={defaultRanges}
          preset={preset}
          purpose={purpose}
        />
      ) : (
        left === 0 && (
          <p role="alert" className="text-sm text-destructive">
            {t('sensors.pair.notFound')}
          </p>
        )
      )}
    </div>
  )
}

/** Why the fingerprints changed; brought into view when it appears. */
function AskedAgain() {
  const { t } = useTranslation()
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    // Not returned: browsers may answer with a promise, which is no clean-up.
    ref.current?.scrollIntoView?.({ block: 'nearest' })
  }, [])
  return (
    <Alert ref={ref}>
      <AlertTriangle className="h-4 w-4" />
      <AlertDescription>{t('sensors.pair.err.replaced')}</AlertDescription>
    </Alert>
  )
}

/** What the platform knew of a re-paired sensor (sensorpairing.RepairBefore). */
export interface RepairBefore {
  hostname?: string
  ip_address?: string
  os?: string
  arch?: string
  version?: string
  status?: string
  auth_kind?: string
  last_seen_at?: string
}

type RepairView = SensorPairingView & { repair_reason?: string; repair_before?: RepairBefore }

/**
 * Re-pair review: the sensor as the platform last saw it next to the host
 * that holds the new key. A difference is expected after a move or rebuild;
 * one nobody can explain is a reason to reject.
 */
export function RepairComparison({ view }: { view: SensorPairingView }) {
  const { t, locale } = useTranslation()
  const v = view as RepairView
  const before = v.repair_before ?? {}
  const facts = view.host_facts ?? {}
  const rows = [
    { key: 'hostname', before: before.hostname, now: facts.hostname },
    { key: 'address', before: before.ip_address, now: view.source_ip },
    {
      key: 'system',
      before: [before.os, before.arch].filter(Boolean).join(' / '),
      now: [facts.os, facts.arch].filter(Boolean).join(' / '),
    },
    { key: 'version', before: before.version, now: facts.sensor_version },
  ]
  return (
    <section
      aria-labelledby="repair-compare-title"
      className="space-y-2 rounded-lg border p-3"
      data-testid="repair-comparison"
    >
      <h4 id="repair-compare-title" className="text-sm font-medium">
        {t('sensors.repair.compare.title')}
      </h4>
      {v.repair_reason && (
        <p className="text-xs text-muted-foreground">
          {t('sensors.repair.compare.reason', undefined, {
            reason: t(`sensors.repair.reason.${v.repair_reason}.title`),
          })}
        </p>
      )}
      <table className="w-full table-fixed text-sm">
        <thead>
          <tr className="text-left text-xs text-muted-foreground">
            <th scope="col" className="w-1/4 pb-1 font-medium">
              <span className="sr-only">{t('sensors.repair.compare.fact')}</span>
            </th>
            <th scope="col" className="pb-1 font-medium">
              {t('sensors.repair.compare.before')}
            </th>
            <th scope="col" className="pb-1 font-medium">
              {t('sensors.repair.compare.now')}
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const changed = !!r.before && !!r.now && r.before !== r.now
            return (
              <tr key={r.key} className="align-top">
                <th scope="row" className="py-1 pr-2 text-left font-normal text-muted-foreground">
                  {t(`sensors.repair.compare.${r.key}`)}
                </th>
                <td className="py-1 pr-2 break-words">
                  {r.before || (
                    <EmptyCell
                      title={t(
                        'sensors.repair.compare.noBefore',
                        'The platform has no record of this fact'
                      )}
                    />
                  )}
                </td>
                <td className="py-1 break-words">
                  {r.now || (
                    <EmptyCell
                      title={t('sensors.repair.compare.noNow', 'The host did not send this fact')}
                    />
                  )}
                  {changed && (
                    <SignalChip className="ml-1.5">
                      {t('sensors.repair.compare.changed')}
                    </SignalChip>
                  )}
                </td>
              </tr>
            )
          })}
          <tr className="align-top">
            <th scope="row" className="py-1 pr-2 text-left font-normal text-muted-foreground">
              {t('sensors.repair.compare.lastSeen')}
            </th>
            <td className="py-1 pr-2" colSpan={2}>
              {before.last_seen_at
                ? formatRelative(before.last_seen_at, '-', locale)
                : t('sensors.repair.compare.neverSeen')}
            </td>
          </tr>
        </tbody>
      </table>
    </section>
  )
}

function ApprovalForm({
  view,
  code,
  pick,
  onClosed,
  onReplaced,
  onApproved,
  onRejected,
  defaultRanges,
  preset,
  purpose,
}: {
  view: SensorPairingView
  code?: string
  /** The fingerprint picked above the facts ("" before a pick). */
  pick: string
  /** A wrong pick closed the request; the message says so. */
  onClosed: (message: string) => void
  onReplaced?: () => void
  onApproved: (v: SensorPairingView) => void
  onRejected: () => void
  defaultRanges?: string[]
  preset?: ApprovalPreset
  purpose?: PairingPurpose
}) {
  const { t } = useTranslation()
  const ids = {
    form: useId(),
    name: useId(),
    type: useId(),
    profile: useId(),
    integration: useId(),
    stepUp: useId(),
    ranges: useId(),
    scope: useId(),
    trusted: useId(),
  }
  const canApprove = useHasPermission(Permission.SensorsApprove)
  const canReadZones = useHasPermission(Permission.ScanZonesRead)
  const canWriteZones = useHasPermission(Permission.ScanZonesWrite)
  const canWiden = useHasPermission(Permission.SensorsGrantWiden)
  const canWriteScope = useHasPermission(Permission.ScopeWrite)
  const { data: zonesData } = useScanZones(canReadZones)
  const zones = useMemo(() => zonesData?.data ?? [], [zonesData?.data])
  const stepUp = stepUpMethodOf(view.step_up)
  const org = useApprovalOrganization(view)
  const repair = !!view.repair_sensor_id
  // A re-pair keeps its grant, so nothing is proposed for it.
  const proposal = !repair && purpose ? PURPOSE_PROPOSALS[purpose] : undefined
  // A scanning sensor that printed its own code: only its name is asked. Its
  // networks, trust and role are set once it is online. Another product
  // (a collector, a connector) still needs its role here.
  // A purpose proposes a role, which the approver must see and may change.
  const nameOnly =
    !repair &&
    !proposal &&
    view.mode === 'forward' &&
    (view.host_facts?.product || SCANNING_SENSOR) === SCANNING_SENSOR

  const [name, setName] = useState(
    preset?.name || view.host_facts?.name || view.host_facts?.hostname || ''
  )
  const [type, setType] = useState<SensorType>('worker')
  const [position, setPosition] = useState<SensorPosition>('inside')
  const [zoneIds, setZoneIds] = useState<string[]>([])
  const [profile, setProfile] = useState(
    preset?.profile ?? proposal?.profile ?? DEFAULT_GRANT_PROFILE
  )
  const [integration, setIntegration] = useState(preset?.integration ?? proposal?.integration ?? '')
  const [ranges, setRanges] = useState((defaultRanges ?? []).join(', '))
  // The server's refusal of the networks, shown under that field.
  const [rangesError, setRangesError] = useState<string | null>(null)
  const rangesRef = useRef<HTMLInputElement>(null)
  const [alsoScope, setAlsoScope] = useState(true)
  // The approver compared the fingerprint and re-verifies to approve: for a
  // profile without credentials trust comes in the same step, ticked by
  // default (untick to keep it New: passive work only).
  const [trustChoice, setTrustChoice] = useState(true)
  // Signing in confirms one request, so what was typed is gone with it.
  const [typed, setTyped] = useState<{ request?: string; text: string } | null>(null)
  const secret = typed && typed.request === view.id ? typed.text : ''
  const setSecret = (text: string) => setTyped(text ? { request: view.id, text } : null)
  // An answer belongs to the request it was given for, like the pick.
  const [answer, setAnswer] = useState<{ request?: string; text: string } | null>(null)
  const error = answer && answer.request === view.id ? answer.text : null
  const setError = (text: string | null) => setAnswer(text ? { request: view.id, text } : null)
  const [busy, setBusy] = useState<'approve' | 'reject' | null>(null)
  const secretRef = useRef<HTMLInputElement>(null)
  const errorRef = useRef<HTMLParagraphElement>(null)

  // The buttons stay in sight while the form scrolls: so must their answer.
  useEffect(() => {
    if (error) errorRef.current?.scrollIntoView?.({ block: 'nearest' })
  }, [error])

  // A failed step-up clears the typed secret; never keep a password around.
  useEffect(() => () => setTyped(null), [])

  // What the approval may also set up (the API decides again).
  const showNetworks = !repair && !nameOnly && canWriteZones && ZONE_PROFILES.includes(profile)
  const rangeList = showNetworks ? parseRangeList(ranges) : []
  // The person answered "internal networks" in Add sensor (defaultRanges is
  // set, even when empty): an internal scanner then needs its networks, so
  // its zone exists at approval and the first internal scan runs. Picking an
  // existing zone under More options answers it too.
  const networksRequired =
    showNetworks &&
    defaultRanges !== undefined &&
    profile === INTERNAL_SCANNER_PROFILE &&
    zoneIds.length === 0
  const showScope = rangeList.length > 0 && canWriteScope
  const showTrust =
    !repair && !!view.trust_eligible && canWiden && TRUSTABLE_AT_APPROVAL.includes(profile)
  const trusted = showTrust && trustChoice

  const needsSecret = stepUp !== 'fresh_sign_in'
  const integrationOk = validIntegrationName(integration)
  const canSubmit =
    canApprove &&
    !!org.id &&
    !org.mismatch &&
    pick !== '' &&
    (repair || (name.trim() !== '' && integrationOk)) &&
    (!networksRequired || rangeList.length > 0) &&
    (!needsSecret ||
      (stepUp === 'totp' ? secret.length === TOTP_CODE_LENGTH : secret.trim() !== '')) &&
    busy === null

  const approve = async () => {
    if (!view.id) return
    setError(null)
    setRangesError(null)
    setBusy('approve')
    try {
      const res = await approvePairing(view.id, {
        code,
        fingerprint: pick,
        organization_id: org.id,
        step_up:
          stepUp === 'totp'
            ? { totp: secret.trim() }
            : stepUp === 'password'
              ? { password: secret }
              : {},
        name: name.trim(),
        type,
        zone_ids: zoneIds,
        grant_profile: grantProfileValue(profile, integration),
        repair_sensor_id: view.repair_sensor_id || undefined,
        trusted: trusted || undefined,
        ranges: rangeList.length > 0 ? rangeList : undefined,
        position: repair ? undefined : position,
      })
      setSecret('')
      toast.success(t('sensors.pair.approvedTitle'))
      await invalidateSensorsCache()
      if (showScope && alsoScope) await addNetworksToScope(name.trim())
      onApproved({ ...view, ...res })
    } catch (err) {
      setSecret('')
      const message = pairingErrorMessage(err, t('sensors.pair.err.approve'), t)
      if (isRangesError(err) && showNetworks) {
        // Say it where the fix is: under the networks, with the field focused.
        setRangesError(message)
        rangesRef.current?.focus()
        return
      }
      if ((err as { code?: string } | null)?.code === 'FINGERPRINT_MISMATCH') {
        onClosed(message)
        await invalidateSensorsCache()
        return
      }
      setError(message)
      if (isReplacedError(err)) {
        onReplaced?.()
        return
      }
      secretRef.current?.focus()
    } finally {
      setBusy(null)
    }
  }

  // Scope is its own record: the scope service and its approvals decide,
  // after the sensor exists. A refusal or a pending approval is reported,
  // never undoes the approval.
  const addNetworksToScope = async (sensorName: string) => {
    try {
      const res = await createScopeTargetsBulk({
        items: rangeList.map((r) => ({ target_type: scopeTargetTypeOf(r), pattern: r })),
        reason: t('sensors.pair.setup.scopeReason', undefined, { name: sensorName }),
      })
      reportBulkResult(t, res)
      await invalidateScopeCache()
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.pair.setup.scopeFailed')))
    }
  }

  const reject = async () => {
    if (!view.id) return
    setError(null)
    setBusy('reject')
    try {
      await rejectPairing(view.id, code)
      toast.success(t('sensors.pair.rejectedToast'))
      onRejected()
    } catch (err) {
      setError(pairingErrorMessage(err, t('sensors.pair.err.reject'), t))
      if (isReplacedError(err)) onReplaced?.()
    } finally {
      setBusy(null)
    }
  }

  const selected = GRANT_PROFILES.find((p) => p.value === profile)
  const showsProposal =
    !!proposal && profile === proposal.profile && integration === proposal.integration
  const chooseProfile = (next: string) => {
    setProfile(next)
    // The proposed connector name belongs to the proposed profile only.
    if (proposal) setIntegration(next === proposal.profile ? proposal.integration : '')
  }

  return (
    <form
      id={ids.form}
      method="post"
      className="space-y-4 border-t pt-4"
      onSubmit={(e) => {
        e.preventDefault()
        if (canSubmit) void approve()
      }}
    >
      {/* A re-pair keeps the sensor's name, type, zones, grant and position. */}
      {!repair && (
        <>
          <div className="space-y-1.5">
            <Label htmlFor={ids.name}>{t('sensors.pair.name')}</Label>
            <Input
              id={ids.name}
              value={name}
              maxLength={100}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          <SensorPositionField value={position} onChange={setPosition} />

          {(showNetworks || showTrust) && (
            <fieldset className="space-y-3 rounded-lg border p-3" data-testid="approval-setup">
              <legend className="px-1 text-sm font-medium">{t('sensors.pair.setup.title')}</legend>
              {showNetworks && (
                <div className="space-y-1.5">
                  <Label htmlFor={ids.ranges}>
                    {t('sensors.pair.setup.ranges')}{' '}
                    <span className="font-normal text-muted-foreground">
                      (
                      {networksRequired
                        ? t('sensors.pair.setup.rangesRequired')
                        : t('sensors.pair.optional')}
                      )
                    </span>
                  </Label>
                  <Input
                    id={ids.ranges}
                    ref={rangesRef}
                    value={ranges}
                    maxLength={2000}
                    placeholder="10.0.0.0/16"
                    spellCheck={false}
                    className="font-mono"
                    aria-required={networksRequired || undefined}
                    aria-invalid={rangesError ? true : undefined}
                    aria-describedby={rangesError ? `${ids.ranges}-error` : undefined}
                    onChange={(e) => {
                      setRanges(e.target.value)
                      setRangesError(null)
                    }}
                  />
                  {rangesError ? (
                    <p id={`${ids.ranges}-error`} role="alert" className="text-sm text-destructive">
                      {rangesError}
                    </p>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {networksRequired && rangeList.length === 0
                        ? t('sensors.pair.setup.rangesNeeded')
                        : t('sensors.pair.setup.rangesHint')}
                    </p>
                  )}
                </div>
              )}
              {showScope && (
                <HintedCheckbox
                  id={ids.scope}
                  checked={alsoScope}
                  onChange={setAlsoScope}
                  label={t('sensors.pair.setup.scope')}
                  hint={t('sensors.pair.setup.scopeHint')}
                />
              )}
              {showTrust && (
                <HintedCheckbox
                  id={ids.trusted}
                  checked={trusted}
                  onChange={setTrustChoice}
                  label={
                    profile === 'collector'
                      ? t('sensors.pair.setup.trustedCollector')
                      : t('sensors.pair.setup.trusted')
                  }
                  hint={
                    profile === 'collector'
                      ? t('sensors.pair.setup.trustedCollectorHint')
                      : t('sensors.pair.setup.trustedHint')
                  }
                />
              )}
            </fieldset>
          )}

          {nameOnly && (
            <p className="text-sm" data-testid="approval-starts-passive">
              {t('sensors.pair.startsPassive')}
            </p>
          )}

          {showsProposal && (
            <p className="text-sm" data-testid="approval-proposed-role">
              {t('sensors.pair.externalScanningRole')}
            </p>
          )}

          {!nameOnly && (
            <Collapsible className="rounded-lg border" defaultOpen={!!proposal}>
              <CollapsibleTrigger className="flex w-full items-center justify-between gap-2 px-3 py-2 text-start text-sm font-medium">
                <span className="min-w-0">
                  <span className="block">{t('sensors.pair.more.title')}</span>
                  <span className="block text-xs font-normal text-muted-foreground">
                    {t('sensors.pair.more.text')}
                  </span>
                </span>
                <ChevronDown className="h-4 w-4 shrink-0" aria-hidden />
              </CollapsibleTrigger>
              <CollapsibleContent className="space-y-4 border-t p-3">
                <div className="space-y-1.5">
                  <Label htmlFor={ids.type}>{t('sensors.pair.type')}</Label>
                  <Select value={type} onValueChange={(v) => setType(v as SensorType)}>
                    <SelectTrigger id={ids.type}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {SENSOR_TYPES.map((st) => (
                        <SelectItem key={st.value} value={st.value}>
                          {t(st.labelKey)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor={ids.profile}>{t('sensors.pair.whatItMayDo')}</Label>
                  <Select value={profile} onValueChange={chooseProfile}>
                    <SelectTrigger id={ids.profile} data-testid="grant-profile">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {GRANT_PROFILES.map((p) => (
                        <SelectItem key={p.value} value={p.value}>
                          {t(`sensors.grantEdit.profile.${p.value}`, p.label)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selected && (
                    <p className="text-xs text-muted-foreground">
                      {t(`sensors.pair.profileDesc.${selected.value}`, selected.description)}
                    </p>
                  )}
                </div>

                {PARAMETERISED_PROFILES.includes(profile) && (
                  <div className="space-y-1.5">
                    <Label htmlFor={ids.integration}>
                      {t('sensors.grantEdit.integration')}{' '}
                      <span className="font-normal text-muted-foreground">
                        ({t('sensors.pair.optional')})
                      </span>
                    </Label>
                    <Input
                      id={ids.integration}
                      value={integration}
                      maxLength={64}
                      placeholder={t('sensors.grantEdit.integrationPlaceholder')}
                      onChange={(e) => setIntegration(e.target.value)}
                      aria-invalid={!integrationOk}
                    />
                  </div>
                )}

                {canReadZones && zones.length > 0 && (
                  <fieldset className="space-y-2">
                    <legend className="text-sm font-medium">{t('sensors.pair.scanZones')}</legend>
                    <div className="flex flex-wrap gap-2">
                      {zones.map((z) => {
                        const on = zoneIds.includes(z.id)
                        return (
                          <ToggleChip
                            key={z.id}
                            pressed={on}
                            onToggle={() =>
                              setZoneIds(
                                on ? zoneIds.filter((x) => x !== z.id) : [...zoneIds, z.id].sort()
                              )
                            }
                          >
                            {z.name}
                          </ToggleChip>
                        )
                      })}
                    </div>
                  </fieldset>
                )}
              </CollapsibleContent>
            </Collapsible>
          )}
        </>
      )}

      {needsSecret && stepUp === 'totp' ? (
        <VerificationCodeInput
          id={ids.stepUp}
          ref={secretRef}
          label={t('sensors.pair.authCode')}
          value={secret}
          onChange={setSecret}
          hint={t('sensors.pair.stepUpHint')}
        />
      ) : needsSecret ? (
        <div className="space-y-1.5">
          <Label htmlFor={ids.stepUp}>{t('sensors.pair.password')}</Label>
          <Input
            id={ids.stepUp}
            ref={secretRef}
            type="password"
            autoComplete="current-password"
            maxLength={256}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">{t('sensors.pair.stepUpHint')}</p>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{t('sensors.pair.recentSignIn')}</p>
      )}

      {!canApprove && (
        <p className="text-sm text-muted-foreground">{t('sensors.pair.needsPermission')}</p>
      )}

      {error && (
        <p ref={errorRef} role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}

      <StepActions>
        <Button
          type="button"
          variant="outline"
          onClick={() => void reject()}
          disabled={busy !== null}
        >
          {busy === 'reject' && <Loader2 className="h-4 w-4 animate-spin" />}
          {t('sensors.pair.reject')}
        </Button>
        <Button type="submit" form={ids.form} disabled={!canSubmit}>
          {busy === 'approve' ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Check className="h-4 w-4" />
          )}
          {repair
            ? t('sensors.repair.approve', undefined, { name: view.repair_sensor_name ?? '' })
            : org.name
              ? t('sensors.pair.approveInto', undefined, { name: org.name })
              : t('sensors.pair.approve')}
        </Button>
      </StepActions>
    </form>
  )
}
