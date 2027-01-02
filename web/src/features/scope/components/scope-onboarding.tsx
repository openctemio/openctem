'use client'

/**
 * Empty In scope view: the first run in three steps. Paste what you own,
 * check what it brings into scans (the add dialog counts it), done. Until an
 * entry covers them, found assets are Not decided: the server's settings say
 * what scans do with them.
 * Design: server/docs/rfcs/RFC-054-scope-model.md.
 */

import { Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'

type Translate = (key: string, fallback?: string) => string

/** The proof sentence of step 2, only where the platform requires proof. */
export function proofStepText(activeProof: string | undefined, t?: Translate): string {
  const tr: Translate = t ?? ((_key, fallback) => fallback ?? '')
  return activeProof === 'platform_sensors'
    ? tr(
        'scope.onboarding.proofPlatform',
        "Scans on the platform's shared sensors also need a DNS TXT record for each domain."
      )
    : ''
}

export function ScopeOnboarding({
  notDecided,
  activeProof,
  canAdd,
  onAdd,
  onExclude,
}: {
  /** What found assets get until an entry covers them (`notDecidedText`). */
  notDecided?: string
  activeProof?: string
  canAdd: boolean
  onAdd: () => void
  /** Opens Put out of scope; the step-3 link is hidden without it. */
  onExclude?: () => void
}) {
  const { t } = useTranslation()
  const proof = proofStepText(activeProof, t)
  const steps = [
    {
      title: t('scope.onboarding.step1.title', 'Paste what you own'),
      body: t(
        'scope.onboarding.step1.body',
        'Domains, IP ranges, repositories, cloud accounts. One per line.'
      ),
    },
    {
      title: t('scope.onboarding.step2.title', 'Check the impact'),
      body: [
        t(
          'scope.onboarding.step2.body',
          'Before you save, it shows how many known assets join scans.'
        ),
        proof,
      ]
        .filter(Boolean)
        .join(' '),
    },
    {
      title: t('scope.onboarding.step3.title', 'Done'),
      body: t(
        'scope.onboarding.step3.body',
        'Names found later under your entries join on their own.'
      ),
    },
  ]
  return (
    <Card data-testid="scope-first-run">
      <CardContent className="space-y-5">
        <div className="space-y-1">
          <h2 className="text-section">{t('scope.onboarding.title', 'Nothing is in scope yet')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('scope.onboarding.description', 'Until then, found assets are {state}.', {
              state: notDecided ?? t('scope.check.notDecided', 'Not decided'),
            })}
          </p>
        </div>
        <ol className="grid gap-4 sm:grid-cols-3">
          {steps.map((s, i) => (
            <li key={s.title} className="flex gap-3">
              <span
                aria-hidden
                className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium tabular-nums"
              >
                {i + 1}
              </span>
              <span className="min-w-0">
                <span className="block text-sm font-medium">{s.title}</span>
                <span className="block text-sm text-muted-foreground text-pretty">{s.body}</span>
              </span>
            </li>
          ))}
        </ol>
        {(canAdd || onExclude) && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {canAdd && (
              <Button size="sm" onClick={onAdd}>
                <Plus className="h-4 w-4" />
                {t('scope.onboarding.add', 'Add what you own')}
              </Button>
            )}
            {onExclude && (
              <span className="flex items-center gap-1 text-sm text-muted-foreground">
                {t('scope.onboarding.neverTouch', 'Anything we must never touch?')}
                <Button variant="link" size="sm" onClick={onExclude}>
                  {t('scope.putOut', 'Put out of scope')}
                </Button>
              </span>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
