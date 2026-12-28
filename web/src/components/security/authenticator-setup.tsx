'use client'

import { ExternalLink } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { Translate } from '@/lib/api/error-message'

import { SecretKey } from './secret-key'
import { TotpQrCode } from './totp-qr-code'

const OTPAUTH = 'otpauth://totp/'

/** The entry as an authenticator app lists it ("OpenCTEM: ana@example.com"). */
export function authenticatorEntryName(uri: string): string | undefined {
  if (!uri.startsWith(OTPAUTH)) return undefined
  try {
    const label = decodeURIComponent(uri.slice(OTPAUTH.length).split('?')[0])
    return label.replace(/:\s*/, ': ') || undefined
  } catch {
    return undefined
  }
}

/**
 * The words after a wrong code during a setup. An app that already has an
 * older entry shows two of them, and only the newest one matches.
 * While an authenticator is being replaced the older entry still signs the
 * person in, so the text does not say to delete it.
 */
export function wrongSetupCodeText(
  t: Translate,
  uri: string | undefined,
  { replacing = false }: { replacing?: boolean } = {}
): string {
  const entry = uri ? authenticatorEntryName(uri) : undefined
  if (!entry) return t('errors.auth.MFA_CODE_INVALID')
  return replacing
    ? t('common.authenticatorSetup.wrongCodeReplacing', undefined, { entry })
    : t('common.authenticatorSetup.wrongCode', undefined, { entry })
}

/**
 * What a person needs to add the account to an authenticator app: the QR code,
 * on a touch screen a link that opens the app on the same device (nobody can
 * scan their own screen), and the key to type.
 */
export function AuthenticatorSetup({
  uri,
  secret,
  size = 176,
}: {
  uri: string
  secret?: string
  size?: number
}) {
  const { t } = useTranslation()
  return (
    <div className="flex w-full flex-col items-center gap-3">
      <TotpQrCode uri={uri} size={size} />
      {uri.startsWith(OTPAUTH) && (
        <Button asChild variant="outline" className="hidden pointer-coarse:inline-flex">
          <a href={uri}>
            <ExternalLink aria-hidden className="size-4" />
            {t('common.authenticatorSetup.open', 'Open in authenticator app')}
          </a>
        </Button>
      )}
      {secret && <SecretKey secret={secret} />}
    </div>
  )
}
