'use client'

import { useCallback, useRef, useState } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Checkbox } from '@/components/ui/checkbox'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { criticalClosuresOf } from '@/features/assets/api/triage-api'

/** How many critical findings a rule would close, and the box to confirm it. */
export function CriticalClosuresNotice({
  count,
  confirmed,
  onConfirmedChange,
}: {
  count: number
  confirmed: boolean
  onConfirmedChange: (confirmed: boolean) => void
}) {
  const { t } = useTranslation()
  const label = t(
    'scope.exclusion.critical.confirm',
    'I confirm it is not ours or gone, and its critical findings close unfixed'
  )
  return (
    <Alert className="border-warning/40 bg-warning/10" data-testid="exclusion-critical">
      <AlertTitle>
        {t(
          'scope.exclusion.critical.title',
          'This closes {count} open critical, P0 or known exploited (KEV) findings as out of scope, not fixed',
          { count }
        )}
      </AlertTitle>
      <AlertDescription>
        <p>
          {t(
            'scope.exclusion.critical.hint',
            'If it is still yours, choose Do not scan instead: its findings stay open.'
          )}
        </p>
        <label className="flex items-start gap-2">
          <Checkbox
            checked={confirmed}
            onCheckedChange={(v) => onConfirmedChange(v === true)}
            aria-label={label}
            data-testid="exclusion-critical-confirm"
          />
          <span>{label}</span>
        </label>
      </AlertDescription>
    </Alert>
  )
}

interface Question {
  pattern: string
  count: number
  answer: (confirmed: boolean) => void
}

/**
 * Puts an exclusion into effect. When the server says it would close critical
 * findings, `ask` shows how many and sends again only once the person ticked
 * the box. It resolves to false when they did not; other errors are thrown.
 */
export function useCriticalConfirm() {
  const [question, setQuestion] = useState<Question | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const open = useRef<Question | null>(null)

  const show = (q: Question | null) => {
    open.current = q
    setConfirmed(false)
    setQuestion(q)
  }
  const answer = (yes: boolean) => {
    const q = open.current
    show(null)
    q?.answer(yes)
  }

  const ask = useCallback(
    async (pattern: string, send: (confirmCritical: boolean) => Promise<unknown>) => {
      try {
        await send(false)
        return true
      } catch (err) {
        const count = criticalClosuresOf(err)
        if (count === null) throw err
        open.current?.answer(false)
        const yes = await new Promise<boolean>((resolve) =>
          show({ pattern, count, answer: resolve })
        )
        if (yes) await send(true)
        return yes
      }
    },
    []
  )

  return {
    ask,
    dialog: (
      <CriticalConfirmDialog
        question={question}
        confirmed={confirmed}
        onConfirmedChange={setConfirmed}
        onAnswer={answer}
      />
    ),
  }
}

function CriticalConfirmDialog({
  question,
  confirmed,
  onConfirmedChange,
  onAnswer,
}: {
  question: Question | null
  confirmed: boolean
  onConfirmedChange: (confirmed: boolean) => void
  onAnswer: (yes: boolean) => void
}) {
  const { t } = useTranslation()
  return (
    <ConfirmDialog
      open={question !== null}
      onOpenChange={(o) => !o && onAnswer(false)}
      title={t('scope.exclusion.critical.question', 'Put {pattern} out of scope?', {
        pattern: question?.pattern ?? '',
      })}
      desc={t('scope.exclusion.critical.nothingYet', 'Nothing has changed yet.')}
      confirmText={t('scope.exclusion.critical.submit', 'Put out of scope')}
      disabled={!confirmed}
      handleConfirm={() => onAnswer(true)}
    >
      {question && (
        <CriticalClosuresNotice
          count={question.count}
          confirmed={confirmed}
          onConfirmedChange={onConfirmedChange}
        />
      )}
    </ConfirmDialog>
  )
}
