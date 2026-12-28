'use client'

/**
 * Every finding of a check that no group decision covers (Critical, High or
 * known exploited, called a likely false positive), in one list whatever its
 * group: the evidence, one decision, the next one. Works by keyboard alone.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'

import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import Link from '@/components/link'
import { ListChecks } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { Kbd } from '@/features/findings/components/triage/kbd'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { QueueEmpty } from '@/features/shared/components/queue'
import { readSerious, useAICheck } from '../api/use-ai-checks'
import { useVisit } from '../api/use-visit'
import { nextSerious } from '../lib/serious-queue'
import { decisionSentence } from '../lib/outcome'
import type { Choice, SeriousItem } from '../types'
import { checkTitle } from './check-page'
import { DecisionDialog } from './decision-dialog'
import { Example } from './example'
import { useChoiceKeys } from './use-choice-keys'

export function OneByOnePage({ id }: { id: string }) {
  const { t } = useTranslation()
  const { data: check, error: checkError, mutate: reload } = useAICheck(id)
  useVisit(check)
  // What was read so far: a decided one stays, so Back still finds it.
  const [queue, setQueue] = useState<SeriousItem[]>([])
  const [decided, setDecided] = useState<ReadonlySet<string>>(new Set())
  const [left, setLeft] = useState(0)
  const [at, setAt] = useState(0)
  const [ended, setEnded] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [seen, setSeen] = useState<string | null>(null)
  const [choice, setChoice] = useState<Choice | null>(null)
  const reading = useRef(false)

  const work = `/ai-work/${encodeURIComponent(id)}`
  const results = `/ai-work/${encodeURIComponent(id)}/results`
  const title = t('aiWork.one.title', 'Decide one by one')
  useBreadcrumbTitle(title)
  useBreadcrumbTitle(check ? checkTitle(t, check) : undefined, work)

  const mayDecide = check?.level === 'prepare' && (check.actions?.includes('decide') ?? false)
  const item = queue[at]
  const needsMore = mayDecide && !item && !ended && !error
  useEffect(() => {
    if (!needsMore || reading.current) return
    reading.current = true
    nextSerious((page) => readSerious(id, page), queue, decided)
      .then(({ items, total }) => {
        setLeft(total)
        if (items.length === 0) setEnded(true)
        else setQueue((q) => [...q, ...items])
      })
      .catch(setError)
      .finally(() => {
        reading.current = false
      })
  }, [needsMore, id, queue, decided])

  // No decision before the evidence is on the screen, and none twice.
  const done = !!item && decided.has(item.finding_id)
  const ready = !!item && !done && seen === item.finding_id
  const onOpened = useCallback((f: string) => setSeen(f), [])
  const next = () => {
    if (item) setAt(at + 1)
  }
  const back = () => {
    if (at > 0) setAt(at - 1)
  }
  const pick = (c: Choice) => {
    if (ready) setChoice(c)
  }
  const again = () => {
    setQueue([])
    setDecided(new Set())
    setAt(0)
    setEnded(false)
    setError(null)
  }
  useChoiceKeys(
    {
      '1': () => pick('real'),
      '2': () => pick('false_positive'),
      j: next,
      ArrowRight: next,
      k: back,
      ArrowLeft: back,
    },
    mayDecide && !choice
  )

  const problem = checkError && !check ? checkError : error
  if (problem) {
    return (
      <Main>
        <ErrorState
          title={title}
          error={problem}
          onRetry={() => {
            setError(null)
            void reload()
          }}
          back={{ href: results, label: t('aiWork.results.title', 'Answers of the AI') }}
        />
      </Main>
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={title}
          description={
            mayDecide && item
              ? t(
                  'aiWork.one.left',
                  '{count, plural, one {# finding waits} other {# findings wait}}. The most serious come first.',
                  { count: left }
                )
              : undefined
          }
        >
          <Button asChild variant="outline">
            <Link href={results}>
              <ListChecks aria-hidden />
              {t('aiWork.results.title', 'Answers of the AI')}
            </Link>
          </Button>
        </PageHeader>
        {check && !mayDecide ? (
          <p className="text-sm" role="status">
            {check.level === 'advise'
              ? t(
                  'aiWork.block.advise',
                  'This work only gives advice. Decide each finding on its own page.'
                )
              : t('aiWork.one.notYours', 'You may read the answers here, but not decide.')}
          </p>
        ) : item ? (
          <>
            <div className="bg-background sticky top-0 z-10 space-y-2 py-2">
              <div
                role="group"
                aria-label={t('aiWork.one.label', 'Your decision')}
                className="grid grid-cols-2 gap-2 sm:grid-cols-4"
              >
                <Button
                  type="button"
                  variant="outline"
                  disabled={!ready}
                  aria-keyshortcuts="1"
                  onClick={() => pick('real')}
                >
                  {t('aiWork.verdict.real', 'Real')}
                  <Kbd className="max-sm:hidden">1</Kbd>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={!ready}
                  aria-keyshortcuts="2"
                  onClick={() => pick('false_positive')}
                >
                  {t('aiWork.trial.falsePositive', 'False positive')}
                  <Kbd className="max-sm:hidden">2</Kbd>
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  disabled={at === 0}
                  aria-keyshortcuts="K ArrowLeft"
                  onClick={back}
                >
                  {t('aiWork.one.previous', 'Back')}
                  <Kbd className="max-sm:hidden">K</Kbd>
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  aria-keyshortcuts="J ArrowRight"
                  onClick={next}
                >
                  {t('aiWork.one.next', 'Next')}
                  <Kbd className="max-sm:hidden">J</Kbd>
                </Button>
              </div>
              {done && (
                <p className="text-sm font-medium" role="status">
                  {t('aiWork.one.decided', 'You have decided this one.')}
                </p>
              )}
            </div>
            <Example
              key={item.finding_id}
              checkId={id}
              findingId={item.finding_id}
              onOpened={onOpened}
            />
          </>
        ) : ended ? (
          <QueueEmpty
            kind="nothing-waiting"
            title={t('aiWork.one.done', 'That was the last one')}
            hint={
              left > 0
                ? t(
                    'aiWork.one.skipped',
                    '{count, plural, one {# finding still waits} other {# findings still wait}}.',
                    { count: left }
                  )
                : undefined
            }
            action={
              left > 0 ? (
                <Button type="button" onClick={again}>
                  {t('aiWork.one.again', 'Look at them again')}
                </Button>
              ) : undefined
            }
          />
        ) : (
          <Skeleton className="h-64 w-full rounded-lg" />
        )}
      </PageStack>
      {item && choice && (
        <DecisionDialog
          target={{ checkId: id, groupKey: item.group, choice, findingId: item.finding_id }}
          onClose={() => setChoice(null)}
          onDecided={(d) => {
            const { ok, text } = decisionSentence(t, d)
            setChoice(null)
            if (!ok) {
              toast.warning(text)
              return
            }
            toast.success(text)
            setDecided((s) => new Set(s).add(item.finding_id))
            setLeft((n) => Math.max(0, n - 1))
            next()
          }}
        />
      )}
    </Main>
  )
}
