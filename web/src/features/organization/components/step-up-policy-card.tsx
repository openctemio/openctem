'use client'

/**
 * Re-verification (step-up) policy, part of the Authentication settings form
 * (saved with its one Save; owner only). API docs:
 * architecture/step-up-reauth.md.
 *
 * Every action behind re-verification belongs to one tier:
 * - critical, shown as "Core actions": the small set a stolen session would
 *   use to take the organization (deleting it, ownership, the security
 *   settings, SSO, a member's two-factor, removing or erasing a member,
 *   revealing a secret, API keys and SCIM tokens, trust, making someone an
 *   administrator). Every time or once per 10 minutes, never off (the
 *   platform floor: the API refuses less, the options are disabled here);
 * - sensitive: every other action behind re-verification (people and roles,
 *   integrations, sensors, secrets, approvals, governance, bulk closes).
 *   Off for a new organization and one that never saved a policy;
 * - routine: one finding's status. Off by default.
 */

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsBlock, SettingsRow, SettingsSection } from '@/features/shared'
import type { StepUpPolicy, StepUpRule, StepUpWindow } from '../types/settings.types'

export type StepUpTier = keyof StepUpPolicy

/** One select value per rule: every_time, off, or a window. */
export type StepUpChoice = 'every_time' | StepUpWindow | 'off'

/** The choices from the most to the least demanding. */
export const STEP_UP_CHOICES: StepUpChoice[] = [
  'every_time',
  '10m',
  '1h',
  '4h',
  '8h',
  'session',
  'off',
]

/** The choices the platform floor allows for critical actions. */
const CRITICAL_ALLOWED: StepUpChoice[] = ['every_time', '10m']

/**
 * What the API applies to an organization that never saved a policy (and
 * gives a new one): the core once per 10 minutes, sensitive and routine off.
 */
export const LEGACY_STEP_UP: StepUpPolicy = {
  critical: { mode: 'once_per_window', window: '10m' },
  sensitive: { mode: 'off' },
  routine: { mode: 'off' },
}

export function choiceOf(rule: StepUpRule | undefined): StepUpChoice {
  if (!rule) return 'off'
  if (rule.mode === 'once_per_window') return rule.window ?? '10m'
  return rule.mode
}

export function ruleOf(choice: StepUpChoice): StepUpRule {
  if (choice === 'every_time' || choice === 'off') return { mode: choice }
  return { mode: 'once_per_window', window: choice }
}

export function isChoiceAllowed(tier: StepUpTier, choice: StepUpChoice): boolean {
  return tier !== 'critical' || CRITICAL_ALLOWED.includes(choice)
}

/** Whether `next` asks less often than `saved` for any tier. */
export function stepUpLooser(saved: StepUpPolicy, next: StepUpPolicy): boolean {
  return (['critical', 'sensitive', 'routine'] as StepUpTier[]).some(
    (tier) =>
      STEP_UP_CHOICES.indexOf(choiceOf(next[tier])) > STEP_UP_CHOICES.indexOf(choiceOf(saved[tier]))
  )
}

export interface StepUpPolicyCardProps {
  policy: StepUpPolicy
  onChange: (p: StepUpPolicy) => void
  disabled?: boolean
}

export function StepUpPolicyCard({ policy, onChange, disabled }: StepUpPolicyCardProps) {
  const { t } = useTranslation()
  return (
    <SettingsSection
      framed
      id="re-verification"
      title={t('org.auth.stepUp.title', 'Re-verification')}
      description={t(
        'org.auth.stepUp.desc',
        'How often people confirm it is them again (authenticator code, password or a new sign-in) before an action. One confirmation counts for every group until its own time runs out.'
      )}
    >
      {/* Least to most protected, as on the board. */}
      {(['routine', 'sensitive', 'critical'] as StepUpTier[]).map((tier) => {
        const id = `step-up-${tier}`
        return (
          <SettingsRow
            key={tier}
            wide
            label={<label htmlFor={id}>{t(`org.auth.stepUp.${tier}`)}</label>}
            hint={t(`org.auth.stepUp.${tier}Hint`)}
            hintId={`${id}-hint`}
          >
            <Select
              value={choiceOf(policy[tier])}
              onValueChange={(v) => onChange({ ...policy, [tier]: ruleOf(v as StepUpChoice) })}
              disabled={disabled}
            >
              <SelectTrigger
                id={id}
                data-testid={id}
                aria-describedby={`${id}-hint`}
                className="w-full"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {STEP_UP_CHOICES.map((choice) => (
                  <SelectItem key={choice} value={choice} disabled={!isChoiceAllowed(tier, choice)}>
                    {t(`org.auth.stepUp.choice.${choice}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </SettingsRow>
        )
      })}
      <SettingsBlock>
        <p className="text-cap text-muted-foreground" data-testid="step-up-floor">
          {t(
            'org.auth.stepUp.floor',
            'Core actions are always asked and cannot be set to longer than 10 minutes: they protect who controls the organization. API keys and connected apps can never do core or sensitive actions, whatever you choose here.'
          )}
        </p>
      </SettingsBlock>
    </SettingsSection>
  )
}
