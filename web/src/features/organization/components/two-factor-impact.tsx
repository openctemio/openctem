'use client'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import type { SecuritySettings } from '../types/settings.types'
import { useTwoFactorImpact } from '../api/use-tenant-settings'

type Rule = Required<
  Pick<SecuritySettings, 'mfa_required' | 'mfa_required_for_admins' | 'sso_require_mfa_evidence'>
>

/** Whether `next` newly asks someone for a second factor, or for better proof of one. */
export function tightensTwoFactor(saved: Rule, next: Rule): boolean {
  if (!next.mfa_required && !next.mfa_required_for_admins) return false
  return (
    (next.mfa_required && !saved.mfa_required) ||
    (next.mfa_required_for_admins && !saved.mfa_required_for_admins && !saved.mfa_required) ||
    (next.sso_require_mfa_evidence && !saved.sso_require_mfa_evidence)
  )
}

interface TwoFactorImpactProps {
  tenantId: string | undefined
  rule: Rule
  revokeKeys: boolean
  onRevokeKeysChange: (v: boolean) => void
}

/**
 * What the unsaved two-factor rule ends when it is saved: AI connections of
 * members without a second factor, and, on request, their API keys.
 */
export function TwoFactorImpact({
  tenantId,
  rule,
  revokeKeys,
  onRevokeKeysChange,
}: TwoFactorImpactProps) {
  const { t } = useTranslation()
  const { impact, isError } = useTwoFactorImpact(tenantId, rule)
  if (impact && impact.connections === 0 && impact.api_keys === 0) return null
  // One notice for every state. aria-busy keeps a screen reader waiting for
  // the number, so it reads the notice once.
  return (
    <Alert data-testid="two-factor-impact" aria-busy={!impact && !isError}>
      <AlertDescription className="space-y-2">
        {!impact && (
          <p>
            {isError
              ? t(
                  'org.auth.mfa.impactUnknown',
                  'Saving ends the AI connections of members without two-factor. Could not count them.'
                )
              : t(
                  'org.auth.mfa.impactLoading',
                  'Saving ends the AI connections of members without two-factor.'
                )}
          </p>
        )}
        {impact && impact.connections > 0 && (
          <p>
            {t(
              'org.auth.mfa.impactConnections',
              '{count, plural, one {Saving ends # AI connection of a member without two-factor.} other {Saving ends # AI connections of members without two-factor.}}',
              { count: impact.connections }
            )}
          </p>
        )}
        {impact && impact.api_keys > 0 && (
          <div className="flex items-start gap-2">
            <Checkbox
              id="two-factor-revoke-keys"
              checked={revokeKeys}
              onCheckedChange={(v) => onRevokeKeysChange(v === true)}
            />
            <Label htmlFor="two-factor-revoke-keys" className="font-normal leading-snug">
              {t(
                'org.auth.mfa.impactKeys',
                '{count, plural, one {Also revoke their # API key. Scripts that use it stop.} other {Also revoke their # API keys. Scripts that use them stop.}}',
                { count: impact.api_keys }
              )}
            </Label>
          </div>
        )}
      </AlertDescription>
    </Alert>
  )
}
