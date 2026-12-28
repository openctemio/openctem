'use client'

import { AlertTriangle, Fingerprint, Key } from 'lucide-react'
import { toast } from 'sonner'
import { Input } from '@/components/ui/input'
import { copyToClipboard } from '@/lib/clipboard'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { SecretValueRow } from './secret-value-row'

export interface LeakedSecretFieldProps {
  /** The credential (credential_leaked exposure) id. */
  credentialId: string
  /** Whether a secret value is stored (revealable). Without one, the mask
   *  and fingerprint may still be shown (the organization keeps no values). */
  hasSecret: boolean
  /** Display-safe mask from the API (`secret_masked`). */
  masked?: string
  /** Keyed fingerprint from the API (`secret_fingerprint`). */
  fingerprint?: string
  /** Extra fields stored encrypted, each with its own eye. */
  hiddenFields?: string[]
  label?: string
  showWarning?: boolean
  className?: string
}

/**
 * Shows a leaked credential's secret the way the API serves it: masked, with a
 * keyed fingerprint. Each stored value has its own eye (SecretValueRow).
 */
export function LeakedSecretField({
  credentialId,
  hasSecret,
  masked,
  fingerprint,
  hiddenFields,
  label,
  showWarning = true,
  className,
}: LeakedSecretFieldProps) {
  const { t } = useTranslation()
  const heading = label ?? t('credentials.secret.label', 'Leaked secret')
  const extra = <HiddenFields credentialId={credentialId} names={hiddenFields} />

  if (!hasSecret) {
    return (
      <div className={cn('rounded-xl border p-4 bg-card', className)}>
        <div className="flex items-center gap-2 mb-3">
          <Key className="h-4 w-4 text-muted-foreground" />
          <h4 className="text-sm font-medium">{heading}</h4>
        </div>
        {masked ? (
          <>
            <Input
              type="text"
              value={masked}
              readOnly
              aria-label={t('credentials.secret.maskedAria', 'Masked secret value')}
              data-testid="leaked-secret-value"
              className="font-mono text-sm tracking-wider"
            />
            <p className="mt-2 text-xs text-muted-foreground">
              {t(
                'credentials.secret.notKept',
                'The value was not kept: your organization keeps only the masked form and the fingerprint.'
              )}
            </p>
          </>
        ) : (
          <p className="text-sm text-muted-foreground italic">
            {t('credentials.secret.none', 'No secret value stored')}
          </p>
        )}
        {fingerprint && (
          <p className="mt-2 flex items-center gap-1 text-xs text-muted-foreground">
            <Fingerprint className="h-3 w-3" />
            <span className="font-mono">{fingerprint}</span>
          </p>
        )}
        {extra}
      </div>
    )
  }

  const handleCopyFingerprint = async () => {
    if (fingerprint && (await copyToClipboard(fingerprint)))
      toast.success(t('credentials.secret.fingerprintCopied', 'Fingerprint copied'))
  }

  return (
    <div className={cn('rounded-xl border p-4 bg-card', className)}>
      <div className="flex items-center gap-2 mb-3">
        <Key className="h-4 w-4 text-warning" />
        <h4 className="text-sm font-medium">{heading}</h4>
      </div>

      {showWarning && (
        <div className="flex items-start gap-2 p-2 mb-3 rounded-lg bg-warning/10 border border-warning/30">
          <AlertTriangle className="h-4 w-4 text-warning mt-0.5 shrink-0" />
          <p className="text-xs text-warning">
            {t(
              'credentials.secret.warning',
              'This is sensitive data. Handle with care and rotate if compromised.'
            )}
          </p>
        </div>
      )}

      <SecretValueRow key={credentialId} credentialId={credentialId} masked={masked} />

      {fingerprint && (
        <button
          type="button"
          onClick={handleCopyFingerprint}
          className="mt-2 flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
          title={t(
            'credentials.secret.fingerprintHint',
            'Same fingerprint = the same secret leaked again. Click to copy.'
          )}
        >
          <Fingerprint className="h-3 w-3" />
          <span className="font-mono">{fingerprint}</span>
        </button>
      )}
      {extra}
    </div>
  )
}

/** Extra fields of the leak record whose value is stored encrypted. */
function HiddenFields({ credentialId, names }: { credentialId: string; names?: string[] }) {
  const { t } = useTranslation()
  if (!names?.length) return null
  return (
    <div className="mt-4 space-y-2">
      <h5 className="text-xs font-medium text-muted-foreground">
        {t('credentials.secret.moreFields', 'Other hidden fields')}
      </h5>
      {names.map((name) => (
        <div key={`${credentialId}/${name}`}>
          <p className="mb-1 font-mono text-xs">{toDisplayText(name, 100)}</p>
          <SecretValueRow credentialId={credentialId} field={name} />
        </div>
      ))}
    </div>
  )
}
