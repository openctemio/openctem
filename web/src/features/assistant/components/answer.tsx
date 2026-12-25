'use client'

import { useMemo } from 'react'
import { Copy, RotateCcw } from 'lucide-react'
import { toast } from 'sonner'
import Markdown, { type Components } from 'react-markdown'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateTime } from '@/lib/app-locale'
import { describePermissionDenied } from '@/lib/api/permission-denied'
import { copyToClipboard } from '@/lib/clipboard'
import { safeInternalHref } from '@/lib/safe-href'
import { toDisplayText } from '@/lib/untrusted-text'
import {
  answerAsText,
  citationOf,
  linkedCitations,
  withCitationLinks,
} from '../lib/answer-markdown'
import type { AssistantCitation, AssistantMessage } from '../types'
import { CitationLink } from './citation-link'
import { Fold } from './fold'
import { Card, ProblemCard } from './problem-card'
import { RecordRows, SourceFacts } from './record-rows'
import { howMuch, Steps } from './steps'

const sourceName = (c: AssistantCitation) =>
  [toDisplayText(c.label, 240) || c.id, toDisplayText(c.asset ?? '', 200)]
    .filter(Boolean)
    .join(', ')

/** The only markdown an answer may use: no image, no heading level, no HTML. */
const ALLOWED = [
  'p', 'strong', 'em', 'ul', 'ol', 'li', 'code', 'pre', 'a', 'br', 'h1', 'h2', 'h3', 'h4',
] // prettier-ignore

function AnswerText({ message }: { message: AssistantMessage }) {
  const { citations } = message
  const text = useMemo(
    () => withCitationLinks(message.content, citations),
    [message.content, citations]
  )
  const components = useMemo<Components>(() => {
    const Heading = ({ children }: { children?: React.ReactNode }) => (
      <p className="font-semibold">{children}</p>
    )
    return {
      h1: Heading,
      h2: Heading,
      h3: Heading,
      h4: Heading,
      p: ({ children }) => <p className="whitespace-pre-line">{children}</p>,
      ul: ({ children }) => <ul className="list-disc space-y-1 ps-5">{children}</ul>,
      ol: ({ children }) => <ol className="list-decimal space-y-1 ps-5">{children}</ol>,
      code: ({ children }) => (
        <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{children}</code>
      ),
      pre: ({ children }) => (
        <pre className="rounded-md border bg-muted/40 p-3 font-mono text-xs whitespace-pre-wrap">
          {children}
        </pre>
      ),
      // A link opens a cited record or nothing: any other target is text.
      a: ({ href, children }) => {
        const n = citationOf(href, citations)
        if (!n) return <span>{children}</span>
        const c = citations[n - 1]
        return (
          <CitationLink
            citation={c}
            label={sourceName(c)}
            title={sourceName(c)}
            className="mx-0.5 inline-flex min-w-5 items-center justify-center rounded border px-1 align-baseline text-xs tabular-nums hover:bg-hov"
          >
            {n}
          </CitationLink>
        )
      },
    }
  }, [citations])
  return (
    <div className="space-y-2 text-sm leading-relaxed [overflow-wrap:anywhere]" dir="auto">
      <Markdown allowedElements={ALLOWED} unwrapDisallowed components={components} skipHtml>
        {text}
      </Markdown>
    </div>
  )
}

/** An AI answer: the text, its records and sources, and how it was found. */
export function Answer({
  message,
  quiet = false,
  onAsk,
  onAgain,
}: {
  message: AssistantMessage
  /** The window already says why this answer failed. */
  quiet?: boolean
  /** Asks a further question the product wrote. */
  onAsk?: (question: string) => void
  /** Asks this answer's question again. */
  onAgain?: () => void
}) {
  const { t } = useTranslation()
  if (message.hidden)
    return (
      <div data-testid="answer-hidden">
        <ProblemCard problem={{ code: 'hidden' }} canConfigure={false} onAgain={onAgain} />
      </div>
    )
  const needs = message.steps.find((s) => s.needs)?.needs
  if (needs)
    return (
      <Card title={t('assistant.card.permission.title', 'You do not have access to this')}>
        <p className="text-muted-foreground">
          {describePermissionDenied({ missing_permissions: [needs] }, t)}
        </p>
      </Card>
    )

  const { citations, steps } = message
  const rows = citations.filter((c) => c.row)
  const linked = linkedCitations(message.content, citations)
  const others = citations.filter((c) => !c.row)
  const listed = steps.findLast((s) => s.list && !s.empty)
  const listHref = safeInternalHref(listed?.list)
  const emptyOpen = steps.length > 0 && steps.findLast((s) => s.empty)?.list?.includes('state=open')
  // A failed answer has nothing of its own to show: the panel says why while the
  // question is new, and this line does when the conversation is reopened.
  const unfinished = message.status !== 'complete' && !(quiet && message.status === 'failed')
  const refused = steps.some((s) => s.error)
  const notes = [
    ...howMuch(steps, message.part_of_data, t),
    message.earlier_numbers &&
      t('assistant.earlierNumbers', 'Numbers are from {date}, with the access you had then.', {
        date: formatDateTime(message.created_at),
      }),
    message.unchecked_numbers &&
      t('assistant.uncheckedNumbers', 'Some numbers could not be checked.'),
    message.left_out &&
      t(
        'assistant.leftOut',
        'Informational findings and compliance checks may be left out, as on the Findings page.'
      ),
  ].filter((n): n is string => !!n)
  const copy = async () => {
    if (await copyToClipboard(answerAsText(message, window.location.origin)))
      toast.success(t('common.copied', 'Copied'))
  }
  const sources = (
    <ol
      className="space-y-1 text-sm"
      aria-label={t('assistant.sources', 'Sources')}
      data-testid="assistant-sources"
    >
      {citations.map((c, i) =>
        c.row ? null : (
          <li key={`${c.type}:${c.id}`} className="flex gap-2">
            <span className="w-5 shrink-0 text-end text-muted-foreground tabular-nums">
              {i + 1}
            </span>
            <span className="min-w-0">
              <CitationLink
                citation={c}
                className="block truncate underline underline-offset-2 hover:text-foreground"
              >
                {toDisplayText(c.label, 240) || c.id}
              </CitationLink>
              <SourceFacts citation={c} />
            </span>
          </li>
        )
      )}
    </ol>
  )
  return (
    <article className="space-y-3" data-testid="assistant-answer" data-status={message.status}>
      {refused && <Steps steps={steps} />}
      {message.content && <AnswerText message={message} />}
      <RecordRows rows={rows} />
      {unfinished && (
        <p className="text-sm text-muted-foreground">
          {message.status === 'canceled'
            ? t('assistant.stopped', 'Stopped.')
            : message.status === 'partial'
              ? t('assistant.partial', 'Not finished. These records were read:')
              : t('assistant.failed', 'No answer.')}
        </p>
      )}
      {listHref && message.content && (
        <Link
          href={safeInternalHref(listHref) ?? '/findings'}
          className="block w-fit text-sm underline underline-offset-2 hover:text-foreground"
        >
          {listed?.total && !listed.capped
            ? t(
                'assistant.openListed',
                '{count, plural, one {Open this finding} other {Open these # findings}} in the list',
                { count: listed.total }
              )
            : t('assistant.openList', 'Open the list')}
        </Link>
      )}
      {others.length > 0 &&
        (others.every((c) => linked.has(c)) ? (
          <Fold
            label={t('assistant.sourceCount', '{count, plural, one {# source} other {# sources}}', {
              count: others.length,
            })}
          >
            {sources}
          </Fold>
        ) : (
          sources
        ))}
      {emptyOpen && onAsk && (
        <Button
          variant="outline"
          size="sm"
          onClick={() => onAsk(t('assistant.wider.closed', 'Look among the closed ones too'))}
        >
          {t('assistant.wider.closed', 'Look among the closed ones too')}
        </Button>
      )}
      {message.content && (
        <footer className="space-y-1">
          {(notes.length > 0 || citations.length > 0) && (
            <p className="text-xs text-muted-foreground">
              {notes.join(' ') || t('assistant.check', 'Check the sources.')}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
            <span data-testid="ai-answer">{t('assistant.byAI', 'AI answer')}</span>
            <span className="ms-auto flex">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={t('assistant.copy', 'Copy the answer')}
                title={t('assistant.copy', 'Copy the answer')}
                onClick={() => void copy()}
              >
                <Copy aria-hidden />
              </Button>
              {onAgain && (
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t('assistant.askAgain', 'Ask again')}
                  title={t('assistant.askAgain', 'Ask again')}
                  onClick={onAgain}
                >
                  <RotateCcw aria-hidden />
                </Button>
              )}
            </span>
          </div>
          {!refused && steps.length > 0 && (
            <Fold
              label={t('assistant.stepCount', '{count, plural, one {# step} other {# steps}}', {
                count: steps.length,
              })}
            >
              <Steps steps={steps} />
            </Fold>
          )}
        </footer>
      )}
    </article>
  )
}
