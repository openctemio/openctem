'use client'

/**
 * How an attacker could reach an asset, as one line (the list) and as steps
 * (the detail). Both take the steps alone, so any possible path can be drawn
 * with them, wherever it came from.
 */

import { Fragment, type ReactNode } from 'react'
import { ChevronRight, EyeOff, Globe, type LucideIcon } from 'lucide-react'
import { TextLink } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import { getAssetTypeIcon } from '@/features/assets/lib/asset-type-icon'
import { toDisplayText } from '@/lib/untrusted-text'
import type { ChainHop } from '../hooks/use-exposure-chains'
import { assetFindingsHref } from '../lib/attack-path-model'
import { useAttackPathLabels } from './attack-path-labels'

/** More steps than this before the asset fold to the first and the last. */
const MAX_NAMED_STEPS = 3

function StepName({ step }: { step: ChainHop }) {
  const labels = useAttackPathLabels()
  if (step.hidden)
    return (
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        <EyeOff className="size-4 shrink-0" aria-hidden />
        {labels.hiddenTitle}
      </span>
    )
  return (
    <span dir="auto" className="min-w-0 break-words [unicode-bidi:isolate]">
      {toDisplayText(step.name)}
    </span>
  )
}

/** The steps before the asset, in order; the asset itself is not repeated. */
export function PossiblePathLine({ before }: { before: ChainHop[] }) {
  const { t } = useTranslation()
  const folded = before.length > MAX_NAMED_STEPS
  const parts: ReactNode[] = folded
    ? [
        <StepName key="first" step={before[0]} />,
        <span key="more" className="text-muted-foreground">
          {t('prioritization.attackPaths.moreSteps', '{n, plural, one {# step} other {# steps}}', {
            n: before.length - 2,
          })}
        </span>,
        <StepName key="last" step={before[before.length - 1]} />,
      ]
    : before.map((step, i) => <StepName key={i} step={step} />)
  return (
    // A grid, so the icon keeps its place when the path wraps (a phone card
    // wraps every flex row).
    <span
      className="grid min-w-0 grid-cols-[auto_minmax(0,1fr)] gap-x-1.5"
      data-testid="possible-path"
    >
      <Globe className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
      <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 whitespace-normal">
        {parts.length === 0
          ? t('prioritization.attackPaths.direct', 'Directly on the internet')
          : parts.map((part, i) => (
              <Fragment key={i}>
                {i === 0 ? (
                  <span className="inline-flex min-w-0 items-center gap-1">
                    <span className="shrink-0">
                      {t('prioritization.attackPaths.through', 'Through')}{' '}
                    </span>
                    {part}
                  </span>
                ) : (
                  <span className="inline-flex min-w-0 items-center gap-1.5">
                    <span className="sr-only">, </span>
                    <ChevronRight
                      className="size-4 shrink-0 text-muted-foreground rtl:rotate-180"
                      aria-hidden
                    />
                    {part}
                  </span>
                )}
              </Fragment>
            ))}
      </span>
    </span>
  )
}

function Step({
  icon: Icon,
  name,
  note,
  mark,
  last = false,
}: {
  icon: LucideIcon
  name: ReactNode
  note?: ReactNode
  mark?: ReactNode
  last?: boolean
}) {
  return (
    <li className="flex gap-3">
      <span className="flex flex-col items-center gap-1 pt-0.5" aria-hidden>
        <Icon className="size-4 shrink-0 text-muted-foreground" />
        {!last && <span className="w-px flex-1 bg-border-strong" />}
      </span>
      <div className={last ? 'min-w-0 text-body' : 'min-w-0 pb-4 text-body'}>
        <div className="break-words">{name}</div>
        {note && <div className="text-dense text-muted-foreground">{note}</div>}
        {mark && <div className="text-dense">{mark}</div>}
      </div>
    </li>
  )
}

/**
 * The same path as steps from the internet to the asset, which comes last.
 * `linkFindings`: the viewer may open findings, so a step leads to its own.
 */
export function PossiblePathSteps({
  steps,
  linkFindings,
}: {
  steps: ChainHop[]
  linkFindings: boolean
}) {
  const { t } = useTranslation()
  const labels = useAttackPathLabels()
  return (
    <ol data-testid="path-steps">
      <Step
        icon={Globe}
        name={
          <span className="font-medium">
            {t('prioritization.attackPaths.internet', 'Internet')}
          </span>
        }
        note={t('prioritization.attackPaths.internetNote', 'Where an attacker starts')}
      />
      {steps.map((step, i) => {
        const last = i === steps.length - 1
        // The asset is on every path to it: only a step before it can be told apart.
        const mark =
          step.required && !last
            ? t('prioritization.attackPaths.required', 'Every known path uses this step')
            : undefined
        if (step.hidden)
          return (
            <Step
              key={i}
              icon={EyeOff}
              name={<span className="text-muted-foreground">{labels.hiddenTitle}</span>}
              mark={mark}
              last={last}
            />
          )
        const name = toDisplayText(step.name)
        return (
          <Step
            key={i}
            icon={getAssetTypeIcon(step.assetType)}
            name={
              last || !linkFindings ? (
                <span dir="auto" className="font-medium">
                  {name}
                </span>
              ) : (
                <TextLink
                  href={assetFindingsHref(step.assetId)}
                  dir="auto"
                  className="font-medium text-signal-text"
                >
                  {name}
                </TextLink>
              )
            }
            note={step.assetType ? labels.assetType(step.assetType) : undefined}
            mark={mark}
            last={last}
          />
        )
      })}
    </ol>
  )
}
