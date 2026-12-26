'use client'

import { Sparkles } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

/**
 * The one label for anything an AI produced (API docs: architecture/ai-analysis.md,
 * "Labelling"). Every place that shows an AI actor, an AI-proposed request
 * or a value an AI set renders this badge; the gate test `ai-badge-gate.test.ts`
 * fails when a component that renders an AI actor does not.
 *
 * Sources:
 * - `ai_agent`: an AI agent, a service account that takes part in triage
 *   like a person (`name` names it). `accountable` lists the people and teams
 *   answerable for it; it shows as a muted second line;
 * - `ai_application`: an AI application a person connected over MCP (`client`
 *   names it; it is client-supplied text, shown as plain text);
 * - `ai_builtin`: the legacy in-process AI triage result.
 *
 * `verb` picks the wording on an approval request: "Proposed by" instead of the
 * plain label. `mark` is the short mark in a line of text that has already
 * named the AI (`ViaLine`).
 */
export type AIBadgeSource = 'ai_builtin' | 'ai_agent' | 'ai_application'
export type AIBadgeVerb = 'suggested' | 'proposed' | 'mark'

export interface AIBadgeProps {
  source: AIBadgeSource
  /** The AI application's name, for `ai_application`. */
  client?: string
  /** The AI agent's name, for `ai_agent`. */
  name?: string
  /** Names of the people and teams accountable for the AI agent. */
  accountable?: string[]
  verb?: AIBadgeVerb
  /** With `mark`: nobody but the application itself says who it is. */
  unverified?: boolean
  /** A muted line under the badge telling the reader to check before acting. */
  withHint?: boolean
  /**
   * One-line places (a table cell): the badge may get narrower than its
   * label, which then ends in an ellipsis; the whole label is the hover text.
   */
  truncate?: boolean
  className?: string
}

export function AIBadge({
  source,
  client,
  name,
  accountable,
  verb = 'suggested',
  unverified = false,
  withHint = false,
  truncate = false,
  className,
}: AIBadgeProps) {
  const { t } = useTranslation()
  const label =
    markLabel(t, source, verb, unverified) ??
    badgeLabel(t, source, verb, toDisplayText(client ?? '', 80), name)
  const owners = (accountable ?? [])
    .map((o) => toDisplayText(o, 80))
    .filter(Boolean)
    .join(', ')
  return (
    <span
      className={cn(
        'inline-flex flex-col gap-1',
        truncate && 'max-w-full min-w-0',
        // On the text line, lower than it, so the line keeps its height.
        verb === 'mark' && 'max-w-full align-middle',
        className
      )}
    >
      <Badge
        variant="outline"
        className={cn(
          'w-fit gap-1 text-xs',
          truncate && 'max-w-full',
          verb === 'mark' && 'max-w-full py-0 font-normal whitespace-normal'
        )}
        data-testid="ai-badge"
        data-source={source}
        title={truncate ? label : undefined}
      >
        <Sparkles className="h-3 w-3 shrink-0" aria-hidden />
        {truncate ? <span className="truncate">{label}</span> : label}
      </Badge>
      {source === 'ai_agent' && owners && (
        <span className="text-xs text-muted-foreground" data-testid="ai-badge-accountable">
          {t('components.aiBadge.accountable', 'Accountable: {owners}', { owners })}
        </span>
      )}
      {withHint && (
        <span className="text-xs text-muted-foreground">
          {source === 'ai_application'
            ? t(
                'findings.aiProposal.appHint',
                'Written by an AI application for the requester, who cannot approve it. Check the finding before you approve it.'
              )
            : t(
                'findings.aiProposal.hint',
                'An AI suggestion, not a decision. Check the finding before you approve it.'
              )}
        </span>
      )}
    </span>
  )
}

type T = ReturnType<typeof useTranslation>['t']

function markLabel(
  t: T,
  source: AIBadgeSource,
  verb: AIBadgeVerb,
  unverified: boolean
): string | undefined {
  if (verb !== 'mark') return undefined
  if (source === 'ai_agent') return t('components.aiBadge.agent', 'AI agent')
  return unverified
    ? t('components.aiBadge.applicationUnverified', 'AI application, not verified')
    : t('components.aiBadge.application', 'AI application')
}

function badgeLabel(
  t: T,
  source: AIBadgeSource,
  verb: AIBadgeVerb,
  client: string,
  aiAgent?: string
): string {
  const who = toDisplayText(aiAgent ?? '', 80)
  switch (source) {
    case 'ai_application':
      return verb === 'proposed'
        ? t('findings.aiProposal.appBadge', 'Proposed by AI application: {client}', { client })
        : t('components.aiBadge.suggestedApplication', 'Suggested by AI application: {client}', {
            client,
          })
    case 'ai_agent':
      if (verb === 'proposed') {
        return who
          ? t('components.aiBadge.proposedAgentNamed', 'Proposed by AI agent {name}', {
              name: who,
            })
          : t('components.aiBadge.proposedAgent', 'Proposed by AI agent')
      }
      return who
        ? t('components.aiBadge.agentNamed', 'AI agent {name}', { name: who })
        : t('components.aiBadge.agent', 'AI agent')
    default:
      return verb === 'proposed'
        ? t('findings.aiProposal.badge', 'Proposed by AI triage')
        : t('components.aiBadge.suggestedBuiltin', 'Suggested by AI triage')
  }
}
