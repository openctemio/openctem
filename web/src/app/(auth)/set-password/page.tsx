'use client'

import { usePasswordLink } from '@/features/auth/lib/link-token'
import { PasswordTokenForm } from '@/features/auth/components/password-token-form'

/**
 * One-time setup link for an account an administrator created:
 * /set-password#token=...&email=... (public route — the user has no session yet).
 */
export default function SetPasswordPage() {
  const link = usePasswordLink()
  if (link === null) return null
  return <PasswordTokenForm mode="setup" token={link.token} email={link.email} />
}
