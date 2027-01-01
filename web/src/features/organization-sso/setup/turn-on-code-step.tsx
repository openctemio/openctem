'use client'

/** The step of a turn-on that asks for the code of the owner's authenticator app. */

import { VerificationCodeInput } from '@/components/security/verification-code-input'
import { useTranslation } from '@/context/i18n-provider'

export function TurnOnCodeStep({
  value,
  onChange,
  error,
  disabled,
}: {
  value: string
  onChange: (code: string) => void
  error: string | null
  disabled: boolean
}) {
  const { t } = useTranslation()
  return (
    <VerificationCodeInput
      label={t('components.verificationCode.label', 'Code from your authenticator app')}
      value={value}
      onChange={onChange}
      error={error}
      disabled={disabled}
    />
  )
}
