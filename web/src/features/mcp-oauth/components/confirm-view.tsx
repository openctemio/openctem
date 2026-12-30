'use client'

import { useCallback, useEffect, useState } from 'react'
import Link from '@/components/link'
import { CheckCircle2, Loader2, XCircle } from 'lucide-react'

import { EntryActions, EntryBanner, EntryCard, EntryHeader } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { hasServerText, messageOf, serverText } from '@/lib/server-text'
import { toDisplayBlock } from '@/lib/untrusted-text'

import {
  type ConfirmationChange,
  type Decision,
  decideConfirmation,
  fetchConfirmation,
  type McpConfirmation,
} from '../api/confirmations'
import { isRequestId } from '../api/consent'
import { parseChange } from '../lib/change-view'
import { ChangeCard } from './change-card'
import { describeFix, FixChanged, FixSummary } from './confirm-fix'

/**
 * Confirms a change an AI application asked to make (RFC-062 §10). The
 * page is OpenCTEM's, outside the application: the AI application cannot answer it.
 * It shows the exact action as the server describes it; approving lets the
 * application run it once within five minutes.
 */
export function ConfirmView({ id }: { id: string | null }) {
  const { t, locale } = useTranslation()
  const { currentTenant } = useTenant()
  const [item, setItem] = useState<McpConfirmation | null | undefined>(undefined)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState<'approved' | 'denied' | null>(null)
  const [error, setError] = useState<'load' | Exclude<Decision, 'done' | object> | null>(null)
  const [changed, setChanged] = useState<ConfirmationChange | null>(null)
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
          : error === 'failed'
            ? t('mcp.confirm.failed', 'Your answer was not saved. Try again.')
            : null
  const tenantId = currentTenant?.id
  const orgName = currentTenant?.name ?? t('mcp.confirm.thisOrganization', 'this organization')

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

  const decide = async (approve: boolean) => {
    if (!valid) return
    setBusy(true)
    setError(null)
    const answer = await decideConfirmation(id, approve)
    setBusy(false)
    if (answer === 'done') setDone(approve ? 'approved' : 'denied')
    else if (typeof answer === 'string') setError(answer)
    else setChanged(answer)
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
  if (done) {
    return (
      <Message
        title={
          done === 'approved'
            ? t('mcp.confirm.confirmed', 'Confirmed')
            : t('mcp.confirm.refused', 'Refused')
        }
        text={
          done === 'approved'
            ? t(
                'mcp.confirm.confirmedDesc',
                'Go back to {client}: it can now make this change once, within five minutes.',
                { client: item.client_name }
              )
            : t('mcp.confirm.refusedDesc', '{client} will not make this change.', {
                client: item.client_name,
              })
        }
        icon={done === 'approved' ? 'ok' : 'no'}
      />
    )
  }
  const open = item.status === 'pending' && !item.expired
  const fix = describeFix(item)
  const change = parseChange(item, t)
  const action = fix || change ? null : describeAction(item, t, locale)
  const whole = fix !== null || change !== null || action !== null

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
        <ChangeCard view={change} />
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
          {item.expired
            ? t('mcp.confirm.expired', 'This request expired.')
            : t('mcp.confirm.alreadyDecided', 'This request was already answered.')}
        </EntryBanner>
      )}
      {changed && <FixChanged change={changed} />}
      {error && (
        <EntryBanner tone="danger" role="alert">
          {errorText}
        </EntryBanner>
      )}
      <EntryActions layout="row">
        <Button variant="outline" disabled={busy || !open} onClick={() => void decide(false)}>
          {t('mcp.confirm.refuse', 'Refuse')}
        </Button>
        {whole && !changed && (!error || error === 'failed') && (
          <Button variant="signal" disabled={busy || !open} onClick={() => void decide(true)}>
            {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
            {action?.press ?? t('mcp.confirm.confirm', 'Confirm')}
          </Button>
        )}
      </EntryActions>
    </EntryCard>
  )
}

function Message({ title, text, icon }: { title: string; text: string; icon?: 'ok' | 'no' }) {
  const { t } = useTranslation()
  return (
    <EntryCard>
      <EntryHeader
        title={
          <span className="flex items-center gap-2">
            {icon === 'ok' && <CheckCircle2 className="text-success size-5 shrink-0" aria-hidden />}
            {icon === 'no' && (
              <XCircle className="text-muted-foreground size-5 shrink-0" aria-hidden />
            )}
            {title}
          </span>
        }
        description={text}
      />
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

const FIELDS = ['finding_id', 'finding', 'severity', 'content', 'client_visible']
/** The decision's own values; the content block shows them to the reader. */
const DECISION_FIELDS = ['status', 'closure_reason', 'note', 'expires_at']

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
    Object.keys(p).some((k) => !FIELDS.includes(k) && !DECISION_FIELDS.includes(k)) ||
    DECISION_FIELDS.some((k) => p[k] !== undefined && typeof p[k] !== 'string')
  )
    return null
  const msg = messageOf(item.summary_code, { finding: p.finding, severity: p.severity })
  const lead = msg && hasServerText(t, locale, msg) ? serverText(t, locale, msg, '') : ''
  if (!lead) return null
  const press = pressLabel(item.summary_code, t)
  return { lead, content: p.content, clientVisible: p.client_visible, press }
}

/**
 * The application's own text and the client visibility are separate fields:
 * text the application wrote can never pass for the visibility line. The
 * comment keeps its line breaks, and bidi, zero-width and other control
 * characters are shown as visible escapes, never applied (toDisplayBlock), so
 * it reads exactly as it is stored.
 */
function ActionSummary({ lead, content, clientVisible }: DescribedAction) {
  const { t } = useTranslation()
  return (
    <div className="space-y-2" data-slot="mcp-confirm-summary">
      <p className="text-sm break-words">{lead}</p>
      <pre className={PRE} translate="no" aria-label={t('serverText.mcp.text_label', 'Text')}>
        {toDisplayBlock(content, MAX_TEXT_DISPLAY_CHARS)}
      </pre>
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
