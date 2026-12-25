'use client'

import { usePasswordLink } from '@/features/auth/lib/link-token'
import { PasswordTokenForm } from '@/features/auth/components/password-token-form'

/** Forgot-password email link: /reset-password#token=...&email=... */
export default function ResetPasswordPage() {
  const link = usePasswordLink()
  if (link === null) return null
  return <PasswordTokenForm mode="reset" token={link.token} email={link.email} />
}
