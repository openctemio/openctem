'use client'

/** Critical, High and known exploited findings: one at a time, with keys. */
import { useCallback, useState } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { Kbd } from '@/features/findings/components/triage/kbd'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { QueueEmpty } from '@/features/shared/components/queue'
import { decisionSentence } from '../lib/outcome'
import type { Choice, GroupItem } from '../types'
import { DecisionDialog } from './decision-dialog'
import { Example } from './example'
import { useChoiceKeys } from './use-choice-keys'

export function OneByOne({
  checkId,
  groupKey,
  title,
  items,
  onDone,
}: {
  checkId: string
  groupKey: string
  title: string
  items: GroupItem[]
  onDone: () => void
}) {
  const { t } = useTranslation()
  // The list as it was at the start: a decided one does not move the others.
  const [queue] = useState(items)
  const [at, setAt] = useState(0)
  const [seen, setSeen] = useState<string | null>(null)
  const [choice, setChoice] = useState<Choice | null>(null)
  const item = queue[at]
  // No decision before the evidence is on the screen.
  const ready = !!item && seen === item.finding_id
  const onOpened = useCallback((f: string) => setSeen(f), [])
  const later = () => setAt((n) => n + 1)
  const pick = (c: Choice) => {
    if (ready) setChoice(c)
  }
  useChoiceKeys(
    { '1': () => pick('real'), '2': () => pick('false_positive'), '3': later },
    !!item && !choice
  )

  return (
    <PageStack>
      <PageHeader
        title={title}
        description={
          item
            ? t('aiWork.one.at', 'Serious finding {n} of {total}', {
                n: at + 1,
                total: queue.length,
              })
            : undefined
        }
      >
        <Button type="button" variant="outline" onClick={onDone}>
          {t('aiWork.one.back', 'Back to the group')}
        </Button>
      </PageHeader>
      {item ? (
        <>
          <div
            role="group"
            aria-label={t('aiWork.one.label', 'Your decision')}
            className="bg-background sticky top-0 z-10 grid grid-cols-3 gap-2 py-2"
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
            <Button type="button" variant="outline" aria-keyshortcuts="3" onClick={later}>
              {t('aiWork.one.later', 'Later')}
              <Kbd className="max-sm:hidden">3</Kbd>
            </Button>
          </div>
          <Example
            key={item.finding_id}
            checkId={checkId}
            findingId={item.finding_id}
            onOpened={onOpened}
          />
        </>
      ) : (
        <QueueEmpty
          kind="nothing-waiting"
          title={t('aiWork.one.done', 'That was the last one')}
          hint={t('aiWork.one.doneHint', 'What you left for later still waits in the group.')}
        />
      )}
      {item && choice && (
        <DecisionDialog
          target={{ checkId, groupKey, choice, findingId: item.finding_id }}
          onClose={() => setChoice(null)}
          onDecided={(d) => {
            const { ok, text } = decisionSentence(t, d)
            if (ok) toast.success(text)
            else toast.warning(text)
            setChoice(null)
            later()
          }}
        />
      )}
    </PageStack>
  )
}
