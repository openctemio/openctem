'use client'

import { useId, useState, type ReactNode } from 'react'
import Link from '@/components/link'
import { Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'
import { DetailField, DetailFieldGrid } from '@/features/shared/components/detail-sheet'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { KeyValueList } from '@/features/shared/components/text-layout'
import { formatNumber } from '@/lib/app-locale'
import { formatAbsoluteTime } from '@/lib/format-metric'
import { safeHref } from '@/lib/safe-href'
import { toDisplayBlock, toDisplayText } from '@/lib/untrusted-text'

import {
  CHANGE_SEVERITIES,
  type ChangeCount,
  type ChangeField,
  type ChangeRecord,
  type ChangeValue,
  type ChangeView,
} from '../lib/change-view'

/** Records shown with one press of "See all" and "Show more". */
const PAGE = 50
const NAME_CHARS = 240
/** The list page of each kind of record, for "Open in the list". */
const LISTS: Record<string, string> = {
  finding: '/findings',
  asset: '/assets',
  task: '/remediation',
}

/**
 * One change before it is made: what, how many, from which value to which,
 * what follows, who receives data, and whether it can be undone. Names of
 * records and what the AI wrote are data and shown as such. With `before`, the
 * change as it was shown until now, what differs is marked.
 */
export function ChangeCard({
  view,
  before,
  loadRecords,
}: {
  view: ChangeView
  before?: ChangeView
  /** Every record of the change, for "See all". */
  loadRecords: () => Promise<ChangeRecord[]>
}) {
  const { t } = useTranslation()
  const differs = (of: (v: ChangeView) => unknown) =>
    before !== undefined && JSON.stringify(of(view)) !== JSON.stringify(of(before))
  const follows = view.follows ?? []
  const list =
    view.filter && LISTS[view.kind] ? safeHref(`${LISTS[view.kind]}?${view.filter}`) : undefined
  return (
    <div className="space-y-4" data-slot="change-card">
      <p className="text-sm font-medium">
        {t(`mcp.change.act.${view.act}`, undefined, { count: view.count })}
        {differs((v) => [v.act, v.count]) && <Changed />}
      </p>
      <Severities by={view.by_severity} />
      <Fields
        fields={view.fields}
        kind={view.kind}
        changed={(f) => differs((v) => v.fields?.find((x) => x.name === f.name))}
      />
      <Records
        key={view.ids?.join() ?? ''}
        view={view}
        load={loadRecords}
        changed={differs((v) => [v.ids, v.examples])}
      />
      {list && (
        <Button asChild variant="outline" size="sm">
          <Link href={list} target="_blank">
            {t('mcp.change.openList', 'Open the list')}
          </Link>
        </Button>
      )}
      {view.text && (
        <Section title={t('mcp.change.text', 'Written by the AI')} changed={differs((v) => v.text)}>
          <pre
            className="bg-surface-sunken text-dense max-h-60 overflow-auto rounded-md p-3 break-words whitespace-pre-wrap"
            translate="no"
          >
            {toDisplayBlock(view.text, 60000)}
          </pre>
        </Section>
      )}
      <Counts
        title={t('mcp.change.leftOut', 'Left as they are')}
        counts={view.left_out}
        changed={differs((v) => v.left_out)}
      />
      <Counts
        title={t('mcp.change.lost', 'Lost for good')}
        counts={view.lost}
        changed={differs((v) => v.lost)}
        strong
      />
      {view.sends_to && view.sends_to.length > 0 && (
        <Section title={t('mcp.change.sendsTo', 'Sent to')} changed={differs((v) => v.sends_to)}>
          <ul className="space-y-1 text-sm">
            {view.sends_to.map((r) => (
              <li key={r.name} className="break-words">
                <span translate="no">{toDisplayText(r.name, NAME_CHARS)}</span>
                {r.outside && (
                  <span className="text-warning ms-2 font-medium">
                    {t('mcp.change.outside', 'outside your organization')}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </Section>
      )}
      {(follows.length > 0 || Boolean(view.asks)) && (
        <Section
          title={t('mcp.confirm.fix.then', 'After you confirm:')}
          changed={differs((v) => [v.follows, v.asks])}
        >
          <ul className="list-disc space-y-1 ps-5 text-sm">
            {Boolean(view.asks) && (
              <li>
                {t(
                  'mcp.change.asks',
                  '{count, plural, one {# goes to another person for a decision} other {# go to another person for a decision}}',
                  { count: view.asks ?? 0 }
                )}
              </li>
            )}
            {follows.map((f) => (
              <li key={f}>{t(`mcp.change.follows.${f}`)}</li>
            ))}
          </ul>
        </Section>
      )}
      <p className={view.undo === 'no' ? 'text-sm font-medium' : 'text-muted-foreground text-sm'}>
        {view.undo === 'days'
          ? t(
              'mcp.change.undo.days',
              '{days, plural, one {You can undo this for # day} other {You can undo this for # days}}',
              { days: view.undo_days ?? 0 }
            )
          : view.undo === 'yes'
            ? t('mcp.change.undo.yes', 'You can undo this')
            : t('mcp.change.undo.no', 'This cannot be undone')}
        {differs((v) => [v.undo, v.undo_days]) && <Changed />}
      </p>
      {view.sign_in_again && (
        <p className="text-sm">{t('mcp.change.signIn', 'You may have to sign in again')}</p>
      )}
    </div>
  )
}

/** Marks what is not as the person saw it before. */
function Changed() {
  const { t } = useTranslation()
  return (
    <span className="text-warning ms-2 text-xs font-medium">
      {t('mcp.change.changed', 'Changed')}
    </span>
  )
}

function Section({
  title,
  changed,
  children,
}: {
  title: string
  changed?: boolean
  children: ReactNode
}) {
  const id = useId()
  return (
    <section aria-labelledby={id} className="space-y-1">
      <div>
        <h2 id={id} className="text-muted-foreground text-cap inline">
          {title}
        </h2>
        {changed && <Changed />}
      </div>
      {children}
    </section>
  )
}

function Severities({ by }: { by?: Record<string, number> }) {
  const { t } = useTranslation()
  const shown = CHANGE_SEVERITIES.filter((s) => by?.[s])
  if (!by || shown.length === 0) return null
  return (
    <ul
      className="flex flex-wrap gap-x-3.5 gap-y-2"
      aria-label={t('mcp.confirm.fix.severities', 'Severities')}
    >
      {shown.map((s) => (
        <li key={s} className="flex items-center gap-1 text-sm tabular-nums">
          {formatNumber(by[s])} <SeverityBadge severity={s} />
        </li>
      ))}
    </ul>
  )
}

/** A value by its type; text that came from outside is shown, never applied. */
function useValueText(kind: string) {
  const { t, locale } = useTranslation()
  return (type: string, v: ChangeValue): string => {
    if (v.empty) return t('mcp.change.nothing', 'Nothing')
    if (v.values) return v.values.map((x) => toDisplayText(x, NAME_CHARS)).join(', ')
    const raw = toDisplayText(v.label || v.value || '', NAME_CHARS)
    if (type === 'status' && kind === 'finding') return t(`findings.status.${v.value}`, raw)
    if (type === 'status' && kind === 'task') return t(`remediationHub.state.${v.value}`, raw)
    if (type === 'severity') return t(`severity.${v.value}`, raw)
    if (type === 'date') return formatAbsoluteTime(v.value ?? '', locale) || raw
    return raw
  }
}

function Fields({
  fields,
  kind,
  changed,
}: {
  fields?: ChangeField[]
  kind: string
  changed?: (f: ChangeField) => boolean
}) {
  const { t } = useTranslation()
  const text = useValueText(kind)
  if (!fields || fields.length === 0) return null
  return (
    <KeyValueList
      items={fields.map((f) => ({
        key: f.name,
        label: t(`mcp.change.field.${f.name}`),
        value: (
          <span translate="no">
            {f.old && f.old.length > 0 && (
              <>
                <s className="text-muted-foreground">
                  {f.old
                    .map((o) =>
                      o.count ? `${text(f.type, o)} (${formatNumber(o.count)})` : text(f.type, o)
                    )
                    .join(', ')}
                  {f.old_more
                    ? `, ${t('mcp.change.oldMore', '{count, plural, one {# other} other {# others}}', { count: f.old_more })}`
                    : null}
                </s>{' '}
              </>
            )}
            <span className="font-medium">{text(f.type, f.new)}</span>
            {changed?.(f) && <Changed />}
          </span>
        ),
      }))}
    />
  )
}

function Records({
  view,
  load,
  changed,
}: {
  view: ChangeView
  load: () => Promise<ChangeRecord[]>
  changed: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  const [all, setAll] = useState<ChangeRecord[] | null>(null)
  const [open, setOpen] = useState(PAGE)
  const [state, setState] = useState<'idle' | 'busy' | 'failed'>('idle')
  const examples = view.examples ?? []
  const shown = all ? all.slice(0, open) : examples
  const left = view.count - shown.length
  if (shown.length === 0 && left === 0) return null

  const more = async () => {
    if (all) {
      setOpen((n) => n + PAGE)
      return
    }
    setState('busy')
    try {
      const got = await load()
      // A list that is not whole is not "all".
      if (got.length !== view.count) throw new Error('records missing')
      setAll(got)
      setState('idle')
    } catch {
      setState('failed')
    }
  }

  return (
    <div className="space-y-2">
      {changed && <Changed />}
      <ul
        className="max-h-80 divide-y overflow-auto rounded-md border"
        tabIndex={0}
        aria-label={t('mcp.change.records', 'Records')}
      >
        {shown.map((r) => (
          <li key={r.id || r.name} className="space-y-1 px-3 py-2 text-sm">
            {r.into ? (
              <Pair closes={r} stays={r.into} />
            ) : (
              <div className="flex items-start justify-between gap-3">
                <span className="min-w-0 break-words" translate="no">
                  {toDisplayText(r.name, NAME_CHARS)}
                </span>
                {r.severity && <SeverityBadge severity={r.severity} variant="inline" />}
              </div>
            )}
            <Fields fields={r.fields} kind={view.kind} />
          </li>
        ))}
      </ul>
      {left > 0 && (
        <Button variant="outline" size="sm" disabled={state === 'busy'} onClick={() => void more()}>
          {state === 'busy' && <Loader2 className="size-4 animate-spin" aria-hidden />}
          {all
            ? t('mcp.confirm.fix.more', 'Show more ({count} left)', { count: left })
            : t('mcp.confirm.fix.all', 'See all {count}', { count: view.count })}
        </Button>
      )}
      <FieldError
        id={`${id}-list`}
        error={state === 'failed' ? t('mcp.change.listFailed', 'Could not load the list.') : null}
      />
    </div>
  )
}

/** Both findings of a pair side by side, to compare before one is folded. */
function Pair({ closes, stays }: { closes: ChangeRecord; stays: ChangeRecord }) {
  const { t } = useTranslation()
  const sides = [
    { record: closes, label: t('mcp.change.pair.closes', 'Becomes the duplicate') },
    { record: stays, label: t('mcp.change.pair.stays', 'Stays') },
  ]
  return (
    <DetailFieldGrid>
      {sides.map(({ record, label }) => (
        <DetailField key={record.id} label={label} className="space-y-1">
          <Link
            href={`/findings/${encodeURIComponent(record.id)}`}
            target="_blank"
            className="font-medium underline-offset-4 hover:underline"
            translate="no"
          >
            {toDisplayText(record.name, NAME_CHARS)}
          </Link>
          {record.place && (
            <p className="text-muted-foreground text-xs [overflow-wrap:anywhere]" translate="no">
              <BreakText>{toDisplayText(record.place, NAME_CHARS)}</BreakText>
            </p>
          )}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            {record.severity && <SeverityBadge severity={record.severity} variant="inline" />}
            {record.status && (
              <span>
                {t(`findings.status.${record.status}`, toDisplayText(record.status, NAME_CHARS))}
              </span>
            )}
          </div>
        </DetailField>
      ))}
    </DetailFieldGrid>
  )
}

function Counts({
  title,
  counts,
  changed,
  strong,
}: {
  title: string
  counts?: ChangeCount[]
  changed?: boolean
  strong?: boolean
}) {
  const { t } = useTranslation()
  if (!counts || counts.length === 0) return null
  return (
    <Section title={title} changed={changed}>
      <ul className={strong ? 'space-y-1 text-sm font-medium' : 'space-y-1 text-sm'}>
        {counts.map((c) => (
          <li key={c.what}>{t(`mcp.change.counted.${c.what}`, undefined, { count: c.count })}</li>
        ))}
      </ul>
    </Section>
  )
}
