'use client'

/** One piece of work given to the AI: the screen its state asks for. */
import { useState } from 'react'
import { CircleStop, MoreHorizontal } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import Link from '@/components/link'
import { ActionMenu } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { get } from '@/lib/api/client'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'
import {
  aiCheckUrl,
  changeAICheck,
  enlargeTrial,
  runCheck,
  sendCheckCommand,
  useAICheck,
} from '../api/use-ai-checks'
import { useVisit } from '../api/use-visit'
import { checkNotice, checkScreen, type NoticeAction } from '../lib/check-view'
import { zoneName } from '../lib/zone-name'
import type { AICheck, CheckLevel } from '../types'
import { CheckNoticeBand } from './check-notice-band'
import { FirstPart } from './first-part'
import { ProgressScreen } from './progress-screen'
import { RaiseLimitDialog } from './raise-limit-dialog'
import { ReadyScreen } from './ready-screen'
import { TrialResult } from './trial-result'
import { TrialScreen } from './trial-screen'

export function checkTitle(
  t: (k: string, f: string, v: Record<string, string | number>) => string,
  check: AICheck
) {
  return t('aiWork.check.title', 'AI work on {count, plural, one {# finding} other {# findings}}', {
    count: check.counts.total,
  })
}

export function AICheckPage({ id }: { id: string }) {
  const { t } = useTranslation()
  const { data: check, error, mutate } = useAICheck(id)
  useVisit(check, () => void mutate())
  const [busy, setBusy] = useState(false)
  const [comparing, setComparing] = useState(false)
  const [ending, setEnding] = useState(false)
  const [raising, setRaising] = useState(false)
  /** The server refused to start with an estimate made under older AI settings. */
  const [remade, setRemade] = useState(false)
  const title = check ? checkTitle(t, check) : t('aiWork.check.short', 'AI work')
  useBreadcrumbTitle(title)

  const act = async (step: () => Promise<AICheck>) => {
    if (busy) return
    setBusy(true)
    try {
      await mutate(await step(), { revalidate: false })
    } catch (err) {
      toast.error(getErrorMessage(err, t('aiWork.check.failed', 'That did not work')))
      void mutate()
    } finally {
      setBusy(false)
    }
  }

  const start = (settings: { level: CheckLevel; limit_tokens: number }, before: AICheck) =>
    act(async () => {
      if (settings.level !== before.level || settings.limit_tokens !== before.limit_tokens)
        await changeAICheck(id, settings)
      try {
        const started = await sendCheckCommand(id, 'start')
        setRemade(false)
        return started
      } catch (err) {
        if (!(err instanceof ApiClientError) || err.code !== 'AI_CHECK_SETTINGS_CHANGED') throw err
        const now = await get<AICheck>(aiCheckUrl(id))
        setRemade(true)
        return now
      }
    })

  if (error && !check) {
    return (
      <Main>
        <ErrorState
          title={t('aiWork.check.short', 'AI work')}
          error={error}
          onRetry={() => void mutate()}
          back={{ href: '/ai-work', label: t('aiWork.check.back', 'All AI work') }}
        />
      </Main>
    )
  }
  if (!check) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={title} />
          <Skeleton className="h-64 w-full rounded-lg" />
        </PageStack>
      </Main>
    )
  }

  const actions = check.actions ?? []
  const notice = checkNotice(check)
  const shown = checkScreen(check)
  // The last answer of the trial stays on the screen until the person goes on.
  const trialOpen = shown === 'trial' && (check.trial_left > 0 || comparing)

  const main: Record<NoticeAction, { label: string; run?: () => void; href?: string }> = {
    continue: {
      label:
        check.held === 'first_500'
          ? t('aiWork.action.rest', 'Go on with the rest')
          : t('aiWork.action.continue', 'Continue'),
      run: () => void act(() => sendCheckCommand(id, 'reactivate')),
    },
    new_trial: {
      label: t('aiWork.action.newTrial', 'Try 50 findings again'),
      run: () => void act(() => sendCheckCommand(id, 'reactivate')),
    },
    takeover: {
      label: t('aiWork.action.takeover', 'Take it over'),
      run: () => void act(() => sendCheckCommand(id, 'claim')),
    },
    raise_limit: {
      label: t('aiWork.action.raiseLimit', 'Raise the limit'),
      run: () => setRaising(true),
    },
    open_connection: {
      label: t('aiWork.action.connection', 'Open the AI settings'),
      href: '/settings/ai',
    },
    review: {
      label: t('aiWork.progress.look', 'Look at them'),
      href: `/ai-work/${encodeURIComponent(id)}/results`,
    },
  }
  // Slow leads to the finished work, which the page's own button does already.
  const lead = notice?.action && notice.action !== 'review' ? main[notice.action] : null
  const canPause = actions.includes('suspend') && (!check.held || notice?.retries)
  const canAskAgain = actions.includes('reactivate') && Boolean(lead?.href || notice?.retries)

  // What can be pressed now, in words: a header button shows only its icon on a
  // phone. Where the progress shows, they stand at the end of its first row, so
  // they stay in one place.
  const progress =
    shown === 'first_500' || (shown === 'working' && check.state !== 'trial') || shown === 'report'
  const controls = (lead || canPause || canAskAgain) && (
    <>
      {lead &&
        (lead.href ? (
          <Button asChild>
            <Link href={lead.href}>{lead.label}</Link>
          </Button>
        ) : (
          <Button type="button" disabled={busy} onClick={lead.run}>
            {lead.label}
          </Button>
        ))}
      {canPause && (
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={() => void act(() => sendCheckCommand(id, 'suspend'))}
        >
          {t('aiWork.action.pause', 'Pause')}
        </Button>
      )}
      {canAskAgain && (
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={() => void act(() => sendCheckCommand(id, 'reactivate'))}
        >
          {notice?.retries
            ? t('aiWork.action.tryNow', 'Try now')
            : t('aiWork.action.continue', 'Continue')}
        </Button>
      )}
    </>
  )

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={title}
          description={[
            check.runs_for_name &&
              t('aiWork.check.for', 'Works with the rights of {name}.', {
                name: toDisplayText(check.runs_for_name, 80),
              }),
            check.model &&
              t('aiWork.check.model', 'Model: {name}.', { name: toDisplayText(check.model, 80) }),
            check.hours &&
              t('aiWork.check.hours', 'Works from {from} to {to}, {zone}.', {
                ...check.hours,
                zone: zoneName(check.hours.zone),
              }),
          ]
            .filter(Boolean)
            .join(' ')}
        >
          {/* Ending cannot be undone: it waits behind "More actions", in words. */}
          {actions.includes('cancel') && (
            <ActionMenu
              title={title}
              label={t('common.actionMenu.more', 'More actions')}
              items={[
                {
                  id: 'end',
                  label: t('aiWork.action.end', 'End the work'),
                  icon: CircleStop,
                  destructive: true,
                  onSelect: () => setEnding(true),
                },
              ]}
              trigger={
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  disabled={busy}
                  aria-label={t('common.actionMenu.more', 'More actions')}
                >
                  <MoreHorizontal aria-hidden />
                </Button>
              }
            />
          )}
        </PageHeader>
        {notice && <CheckNoticeBand notice={notice} />}
        {controls && !progress && <div className="flex flex-wrap gap-2">{controls}</div>}

        {remade && (shown === 'preparing' || shown === 'assign') && (
          <p className="text-sm font-medium" role="alert" data-testid="ai-check-remade">
            {t(
              'aiWork.ready.remade',
              'The AI settings have changed. The estimate is made again; look at it before you start.'
            )}
          </p>
        )}
        {shown === 'preparing' && (
          <p className="text-muted-foreground text-sm" role="status">
            {t('aiWork.check.preparing', 'Finding out which findings are the same. A moment.')}
          </p>
        )}
        {shown === 'in_line' && (
          <p className="text-sm" role="status">
            {check.position
              ? t(
                  'aiWork.check.position',
                  'Waits in line, place {position}. It starts by itself.',
                  { position: check.position }
                )
              : t('aiWork.check.inLine', 'Waits for other AI work to end. It starts by itself.')}
          </p>
        )}
        {shown === 'assign' && (
          <ReadyScreen
            check={check}
            busy={busy}
            onStart={(settings) => void start(settings, check)}
            onAskAll={(on) => void act(() => changeAICheck(id, { ask_without_proof: on }))}
          />
        )}
        {trialOpen && (
          <TrialScreen
            check={check}
            onComparing={(on) => {
              setComparing(on)
              if (!on) void mutate()
            }}
          />
        )}
        {shown === 'trial' && !trialOpen && (
          <TrialResult
            check={check}
            busy={busy}
            onRun={(kinds) => void act(() => runCheck(id, kinds))}
            onEnlarge={(kind) => void act(() => enlargeTrial(id, kind))}
          />
        )}
        {shown === 'working' && check.state === 'trial' && (
          <p className="text-sm" role="status">
            {t(
              'aiWork.check.trialRuns',
              'The AI is looking at the first findings. Then it is your turn; you get a notice.'
            )}
          </p>
        )}
        {shown === 'first_500' && (
          <>
            <FirstPart rows={check.looked_at ?? []} />
            <ProgressScreen
              check={{ ...check, looked_at: [] }}
              mainAction={!lead}
              actions={controls}
            />
          </>
        )}
        {((shown === 'working' && check.state !== 'trial') || shown === 'report') && (
          <ProgressScreen check={check} mainAction={!lead} actions={controls} />
        )}
      </PageStack>
      <ConfirmDialog
        open={ending}
        onOpenChange={setEnding}
        title={t('aiWork.end.title', 'End this work?')}
        desc={t(
          'aiWork.end.text',
          'The AI asks nothing more and this work cannot be continued. Its answers so far stay.'
        )}
        confirmText={t('aiWork.action.end', 'End the work')}
        destructive
        handleConfirm={async () => {
          await act(() => sendCheckCommand(id, 'cancel'))
          setEnding(false)
        }}
      />
      {raising && (
        <RaiseLimitDialog
          check={check}
          onClose={() => setRaising(false)}
          onSave={async (limit) => {
            await act(async () => {
              await changeAICheck(id, { limit_tokens: limit })
              return sendCheckCommand(id, 'reactivate')
            })
            setRaising(false)
          }}
        />
      )}
    </Main>
  )
}
