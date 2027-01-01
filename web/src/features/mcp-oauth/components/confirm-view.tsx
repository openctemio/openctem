'use client'

import { useCallback, useEffect, useState, type ReactNode } from 'react'
import Link from '@/components/link'
import { CheckCircle2, CircleAlert, Loader2, XCircle } from 'lucide-react'

import { EntryActions, EntryBanner, EntryCard, EntryHeader } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { hasServerText, messageOf, serverText } from '@/lib/server-text'
import { toDisplayBlock } from '@/lib/untrusted-text'

import {
  approveConfirmation,
  type ConfirmationChange,
  type Decision,
  type DecisionError,
  denyConfirmation,
  fetchChangeRecords,
  fetchConfirmation,
  type McpConfirmation,
} from '../api/confirmations'
import { isRequestId } from '../api/consent'
import { type ChangeView, MISSING, PAIRS, parseChange } from '../lib/change-view'
import { ChangeCard } from './change-card'
import { describeFix, FixChanged, FixSummary } from './confirm-fix'
import { RecordChoices, useRecordChoices } from './record-choices'

/**
 * Confirms a change an AI application asked to make (RFC-062 §10). The
 * page is OpenCTEM's, outside the application: the AI application cannot answer it.
 * It shows the exact action as the server describes it; Confirm carries it
 * out, and the page then says what became of it.
 */

/** How often the page asks again while a change is being carried out. */
const RUNNING_MS = 3000

export function ConfirmView({ id }: { id: string | null }) {
  const { t, locale } = useTranslation()
  const { currentTenant } = useTenant()
  const [item, setItem] = useState<McpConfirmation | null | undefined>(undefined)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<'load' | DecisionError | null>(null)
  const [changed, setChanged] = useState<ConfirmationChange | null>(null)
  /** The change as it was before it became another one. */
  const [before, setBefore] = useState<ChangeView | null>(null)
  /** Another change stands in its place, also where there is no card to compare. */
  const [replaced, setReplaced] = useState(false)
  const valid = isRequestId(id)
  const errorText =
    error === 'load'
      ? t('mcp.confirm.loadFailed', 'Could not load the request.')
      : error === 'not_open'
        ? t('mcp.confirm.notOpen', 'This request is no longer open (expired or already answered).')
        : error === 'restricted'
          ? t(
              'mcp.confirm.restricted',
              'This belongs to a pentest campaign that is closed to AI applications, so nothing was done.'
            )
          : error === 'ended'
            ? t(
                'mcp.confirm.ended',
                'The application is no longer connected, or may not do this any more. Nothing was done.'
              )
            : error === 'limited'
              ? t(
                  'mcp.confirm.limited',
                  'The application made too many changes. Nothing was done. Try again later.'
                )
              : error === 'sign_in'
                ? t('mcp.confirm.notSignedIn', 'This needs you to sign in again. Nothing was done.')
                : error === 'failed'
                  ? t('mcp.confirm.failed', 'Your answer was not saved. Try again.')
                  : null
  const tenantId = currentTenant?.id
  const orgName = currentTenant?.name ?? t('mcp.confirm.thisOrganization', 'this organization')

  const open = item?.status === 'pending' && !item.expired
  const view = item && (item.status === 'pending' || item.status === 'expired')
  const choices = useRecordChoices(
    item?.id ?? '',
    item?.digest ?? '',
    view ? parseChange(item, t) : null
  )

  const load = useCallback(async () => {
    if (!valid || !tenantId) return
    try {
      setItem(await fetchConfirmation(id))
    } catch {
      setError('load')
      setItem(null)
    }
  }, [id, valid, tenantId])

  useEffect(() => {
    void load()
  }, [load])

  const running = item?.status === 'running'
  useEffect(() => {
    if (!running || !valid) return
    const timer = setInterval(() => {
      // A missed answer is asked for again.
      fetchConfirmation(id).then(
        (now) => now && setItem(now),
        () => undefined
      )
    }, RUNNING_MS)
    return () => clearInterval(timer)
  }, [id, valid, running])

  const decide = async (answering: (shown: McpConfirmation) => Promise<Decision>) => {
    if (!item) return
    setBusy(true)
    setError(null)
    const answer = await answering(item).catch((): Decision => ({ error: 'failed' }))
    setBusy(false)
    if ('denied' in answer) setItem({ ...item, status: 'denied' })
    else if ('made' in answer) setItem(answer.made)
    else if ('now' in answer) {
      setBefore(parseChange(item, t))
      setReplaced(true)
      setItem(answer.now)
    } else if ('changed' in answer) setChanged(answer.changed)
    else setError(answer.error)
  }

  if (!valid)
    return (
      <Message
        title={t('mcp.confirm.nothing', 'Nothing to confirm')}
        text={t('mcp.confirm.invalidLink', 'This link is not a valid confirmation.')}
      />
    )
  if (item === undefined && !error) {
    return (
      <EntryCard aria-busy="true">
        <Skeleton className="h-8 w-2/3" />
        <Skeleton className="h-20 w-full" />
      </EntryCard>
    )
  }
  if (!item) {
    return (
      <Message
        title={t('mcp.confirm.nothing', 'Nothing to confirm')}
        text={
          errorText ??
          t(
            'mcp.confirm.notFound',
            'No such request for you in {org}. Make sure you are signed in as the person who connected the application, in the same organization.',
            { org: orgName }
          )
        }
      />
    )
  }
  if (item.status !== 'pending' && item.status !== 'expired') return <Outcome item={item} />
  const fix = describeFix(item)
  const change = parseChange(item, t)
  const action = fix || change ? null : describeAction(item, t, locale)
  const whole = fix !== null || change !== null || action !== null
  const picks = change?.by_record === true

  return (
    <EntryCard>
      <EntryHeader
        className="break-words"
        title={
          fix
            ? t(
                'mcp.confirm.fix.title',
                '{count, plural, one {{client} wants to report # finding as fixed} other {{client} wants to report # findings as fixed}}',
                { client: item.client_name, count: fix.ids.length }
              )
            : t('mcp.confirm.title', '{client} wants to make a change', {
                client: item.client_name,
              })
        }
        description={t(
          'mcp.confirm.description',
          'Check exactly what it will do. It acts as you, in {org}.',
          {
            org: orgName,
          }
        )}
      />
      {fix ? (
        <FixSummary fix={fix} />
      ) : change ? (
        <ChangeCard
          view={change}
          before={before ?? undefined}
          loadRecords={() => fetchChangeRecords(item.id)}
          choices={
            picks ? (
              <RecordChoices view={change} choices={choices} disabled={busy || !open} />
            ) : undefined
          }
        />
      ) : action ? (
        <ActionSummary {...action} />
      ) : (
        <pre className={PRE}>{item.summary}</pre>
      )}
      {changed ? null : whole || !open ? (
        <EntryBanner tone="warn">
          {t(
            'mcp.confirm.warning',
            'Only confirm if you asked the application to do this. An application can be tricked by content it reads.'
          )}
        </EntryBanner>
      ) : (
        <EntryBanner tone="danger" role="alert">
          {t(
            'mcp.confirm.notShown',
            'This page cannot show the change in full, so it cannot be confirmed here. Refuse it, or let it expire.'
          )}
        </EntryBanner>
      )}
      {!open && (
        <EntryBanner tone="danger" role="alert">
          {t('mcp.confirm.expired', 'This request expired.')}
        </EntryBanner>
      )}
      {open && replaced && !error && (
        <EntryBanner tone="warn">
          {t(
            'mcp.confirm.changedNow',
            'This changed since the page opened, so nothing was done. Check it again.'
          )}
        </EntryBanner>
      )}
      {changed && <FixChanged change={changed} />}
      {error && (
        <EntryBanner tone="danger" role="alert">
          {errorText}
        </EntryBanner>
      )}
      <EntryActions layout="row">
        <Button
          variant="outline"
          disabled={busy || !open}
          onClick={() => void decide((shown) => denyConfirmation(shown.id))}
        >
          {t('mcp.confirm.refuse', 'Refuse')}
        </Button>
        {whole && !changed && (!error || error === 'failed' || error === 'sign_in') && (
          <Button
            variant="signal"
            disabled={busy || !open || (picks && choices.chosen.length === 0)}
            onClick={() =>
              void decide((shown) =>
                approveConfirmation(shown.id, shown.digest, picks ? choices.chosen : undefined)
              )
            }
          >
            {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
            {picks && choices.records
              ? t('mcp.confirm.confirmSome', 'Confirm {count}', { count: choices.chosen.length })
              : (action?.press ??
                // A list is long: what the press does stands on the button too.
                (change?.act === PAIRS
                  ? t(`mcp.change.act.${change.act}`, undefined, { count: change.count })
                  : t('mcp.confirm.confirm', 'Confirm')))}
          </Button>
        )}
      </EntryActions>
      {item.own_setting_asks && (
        <p className="text-center text-sm text-muted-foreground">
          {t('mcp.confirm.askedEachTime', 'Do not want to be asked each time?')}{' '}
          <Link href="/settings/me/connected-apps" className="underline underline-offset-4">
            {t('mcp.confirm.askedEachTimeLink', 'Change it in My connected AI apps.')}
          </Link>
        </p>
      )}
    </EntryCard>
  )
}

type EndIcon = 'ok' | 'no' | 'warn' | 'busy'

const ICONS: Record<EndIcon, ReactNode> = {
  ok: <CheckCircle2 className="text-success size-5 shrink-0" aria-hidden />,
  no: <XCircle className="text-muted-foreground size-5 shrink-0" aria-hidden />,
  warn: <CircleAlert className="text-warning size-5 shrink-0" aria-hidden />,
  busy: <Loader2 className="size-5 shrink-0 animate-spin" aria-hidden />,
}

/** The records left as they are, by reason where the page has words for it. */
function leftOutLines(
  result: McpConfirmation['result'],
  t: ReturnType<typeof useTranslation>['t']
): string[] {
  const reasons: Record<string, number> = {}
  let rest = result?.counts?.left_out ?? 0
  for (const r of result?.records ?? []) {
    if (
      r.outcome !== 'left_out' ||
      !r.code ||
      t(`mcp.change.counted.${r.code}`, MISSING) === MISSING
    )
      continue
    reasons[r.code] = (reasons[r.code] ?? 0) + 1
    rest--
  }
  const lines = Object.entries(reasons).map(([code, count]) =>
    t(`mcp.change.counted.${code}`, undefined, { count })
  )
  if (rest > 0)
    lines.push(t('mcp.confirm.counted.leftOut', '{count} left as they are', { count: rest }))
  return lines
}

/** What became of a change that was answered. */
function Outcome({ item }: { item: McpConfirmation }) {
  const { t } = useTranslation()
  const client = item.client_name
  if (item.status === 'denied')
    return (
      <Message
        title={t('mcp.confirm.refused', 'Refused')}
        text={t('mcp.confirm.refusedDesc', '{client} will not make this change.', { client })}
        icon="no"
      />
    )
  if (item.status === 'running')
    return (
      <Message
        title={t('mcp.confirm.running', 'In progress')}
        text={t('mcp.confirm.runningDesc', 'You can close this page; the work goes on.')}
        icon="busy"
      />
    )
  const outcome = item.status === 'used' ? item.result?.outcome : undefined
  if (!outcome || outcome === 'unknown')
    return (
      <Message
        title={t('mcp.confirm.unknown', 'Result not known')}
        text={t(
          'mcp.confirm.unknownDesc',
          'The server stopped in the middle; check what was done before you ask again.'
        )}
        icon="warn"
      />
    )
  // Refused as a whole: the need came up only while the change was carried out.
  if (item.result?.records?.some((r) => r.code === 'sign_in_again'))
    return (
      <Message
        title={t('mcp.confirm.notDone', 'It did not work')}
        text={t(
          'mcp.confirm.signInAgain',
          'Nothing was changed, because this needs a new sign-in. Sign in again and ask the application once more.'
        )}
        icon="warn"
      />
    )
  const counts = item.result?.counts ?? {}
  const lines = [
    counts.done && t('mcp.confirm.counted.done', '{count} done', { count: counts.done }),
    counts.asked &&
      t('mcp.confirm.counted.asked', '{count} waiting for another person to decide', {
        count: counts.asked,
      }),
    ...leftOutLines(item.result, t),
    counts.failed && t('mcp.confirm.counted.failed', '{count} failed', { count: counts.failed }),
  ].filter(Boolean)
  return (
    <Message
      title={
        outcome === 'done' && counts.asked && !counts.done
          ? t('mcp.confirm.waits', 'Waiting for approval')
          : outcome === 'done'
            ? t('mcp.confirm.done', 'Done')
            : outcome === 'partly'
              ? t('mcp.confirm.partly', 'Partly done')
              : outcome === 'nothing_changed'
                ? t('mcp.confirm.nothingChanged', 'Nothing changed')
                : t('mcp.confirm.notDone', 'It did not work')
      }
      text={t('mcp.confirm.resultDesc', '{client} can see the result.', { client })}
      icon={outcome === 'done' ? 'ok' : outcome === 'nothing_changed' ? 'no' : 'warn'}
    >
      {lines.length > 0 && (
        <ul className="space-y-1 text-sm">
          {lines.map((l) => (
            <li key={String(l)}>{l}</li>
          ))}
        </ul>
      )}
    </Message>
  )
}

function Message({
  title,
  text,
  icon,
  children,
}: {
  title: string
  text: string
  icon?: EndIcon
  children?: ReactNode
}) {
  const { t } = useTranslation()
  return (
    <EntryCard>
      <EntryHeader
        title={
          <span className="flex items-center gap-2" role={icon ? 'status' : undefined}>
            {icon && ICONS[icon]}
            {title}
          </span>
        }
        description={text}
      />
      {children}
      {/* Every end state has a way on: nothing is left to do on this page. */}
      <EntryActions>
        <Button asChild variant="outline">
          <Link href="/">{t('common.access.toDashboard', 'Go to the dashboard')}</Link>
        </Button>
      </EntryActions>
    </EntryCard>
  )
}

/**
 * The text is shown whole: the server stores at most 28 KiB of it, and a
 * character outside the basic plane counts twice in a JS string.
 */
const MAX_TEXT_DISPLAY_CHARS = 60000

const PRE =
  'bg-surface-sunken text-dense max-h-96 overflow-auto rounded-md p-3 break-words whitespace-pre-wrap'

interface DescribedAction {
  lead: string
  content: string
  clientVisible?: boolean
  /** What the application concluded, in the reader's language. */
  result?: string
  needs?: string
  knownBy?: string
  newEvidence?: string
  /** What the button says, where "Confirm" would not tell what the press does. */
  press?: string
}

type Translate = ReturnType<typeof useTranslation>['t']

/** A press that applies the decision, or one that only files a request. */
function pressLabel(code: string, t: Translate): string | undefined {
  switch (code) {
    case 'mcp.decide_finding_status.false_positive':
      return t('mcp.confirm.markFalsePositiveNow', 'Mark as false positive now')
    case 'mcp.decide_finding_status.accepted':
      return t('mcp.confirm.acceptRiskNow', 'Accept the risk now')
    case 'mcp.propose_finding_status.false_positive':
    case 'mcp.propose_finding_status.accepted':
      return t('mcp.confirm.sendRequest', 'Send a request')
    default:
      return undefined
  }
}

const FIELDS = [
  'finding_id',
  'finding',
  'severity',
  'content',
  'client_visible',
  'result',
  'needs',
  'known_by',
  'new_evidence',
]

/** The changes this page can show whole; each names what it does in its text. */
const CODES = new Set([
  'mcp.add_finding_comment',
  'mcp.propose_finding_status.false_positive',
  'mcp.propose_finding_status.accepted',
  'mcp.decide_finding_status.false_positive',
  'mcp.decide_finding_status.accepted',
  'mcp.withdraw_request.false_positive',
  'mcp.withdraw_request.accepted',
  'mcp.draft_pentest_finding',
])

/**
 * What the application asks to do, in the reader's language, or null when the
 * page does not know the code or one of its values. Then only the server's
 * English text can be shown, in which a line the application wrote looks like
 * a line of the server, so the page does not offer Confirm.
 */
function describeAction(
  item: McpConfirmation,
  t: Translate,
  locale: string
): DescribedAction | null {
  const p = item.summary_params ?? {}
  if (
    !item.summary_code ||
    !CODES.has(item.summary_code) ||
    typeof p.content !== 'string' ||
    typeof p.finding !== 'string' ||
    typeof p.severity !== 'string' ||
    (p.finding_id !== undefined && typeof p.finding_id !== 'string') ||
    (p.client_visible !== undefined && typeof p.client_visible !== 'boolean') ||
    Object.keys(p).some((k) => !FIELDS.includes(k))
  )
    return null
  const msg = messageOf(item.summary_code, { finding: p.finding, severity: p.severity })
  const lead = msg && hasServerText(t, locale, msg) ? serverText(t, locale, msg, '') : ''
  const result = p.result === undefined ? '' : codeText(t, locale, 'mcp.ai_result', p.result)
  const needs = p.needs === undefined ? [] : p.needs
  const needed = Array.isArray(needs)
    ? needs.map((n) => codeText(t, locale, 'mcp.ai_need', n))
    : [null]
  const knownBy = p.known_by === undefined ? '' : codeText(t, locale, 'mcp.ai_known_by', p.known_by)
  const newEvidence =
    p.new_evidence === undefined ? '' : codeText(t, locale, 'mcp.ai_new_evidence', p.new_evidence)
  if (!lead || result === null || knownBy === null || newEvidence === null) return null
  // What comes with a result means nothing without one.
  if (needed.includes(null) || (!result && (needed.length > 0 || knownBy || newEvidence)))
    return null
  return {
    lead,
    content: p.content,
    clientVisible: p.client_visible,
    press: pressLabel(item.summary_code, t),
    result: result || undefined,
    needs: needed.join(', ') || undefined,
    knownBy: knownBy || undefined,
    newEvidence: newEvidence || undefined,
  }
}

/** The text of one code of a closed list, or null when the page does not know it. */
function codeText(t: Translate, locale: string, list: string, code: unknown): string | null {
  const msg = typeof code === 'string' && /^[a-z_]+$/.test(code) && messageOf(`${list}.${code}`, {})
  return msg && hasServerText(t, locale, msg) ? serverText(t, locale, msg, '') : null
}

/**
 * The application's own text and the client visibility are separate fields:
 * text the application wrote can never pass for the visibility line. The
 * comment keeps its line breaks, and bidi, zero-width and other control
 * characters are shown as visible escapes, never applied (toDisplayBlock), so
 * it reads exactly as it is stored.
 */
function ActionSummary(action: DescribedAction) {
  const { lead, content, clientVisible, result, needs, knownBy, newEvidence } = action
  const { t } = useTranslation()
  return (
    <div className="space-y-2" data-slot="mcp-confirm-summary">
      <p className="text-sm break-words">{lead}</p>
      <pre className={PRE} translate="no" aria-label={t('serverText.mcp.text_label', 'Text')}>
        {toDisplayBlock(content, MAX_TEXT_DISPLAY_CHARS)}
      </pre>
      {result && (
        <p className="text-sm font-medium" data-slot="mcp-confirm-result">
          {t('serverText.mcp.ai_result_line', 'Conclusion of the application: {result}', {
            result,
          })}
        </p>
      )}
      {knownBy && (
        <p className="text-sm" data-slot="mcp-confirm-known-by">
          {t('serverText.mcp.ai_known_by_line', 'Known by: {how}', { how: knownBy })}
        </p>
      )}
      {newEvidence && (
        <p className="text-sm" data-slot="mcp-confirm-new-evidence">
          {t('serverText.mcp.ai_new_evidence_line', 'New evidence: {what}', { what: newEvidence })}
        </p>
      )}
      {needs && (
        <p className="text-sm" data-slot="mcp-confirm-needs">
          {t('serverText.mcp.ai_need_line', 'Still needed: {needs}', { needs })}
        </p>
      )}
      {clientVisible !== undefined && (
        <p className="text-sm font-medium" data-slot="mcp-confirm-visibility">
          {clientVisible
            ? t('serverText.mcp.client_visible.yes', "Visible to the campaign's client: yes")
            : t(
                'serverText.mcp.client_visible.no',
                "Visible to the campaign's client: no (campaign team only)"
              )}
        </p>
      )}
    </div>
  )
}
