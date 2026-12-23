import { useTwoFactorStatus } from './use-security'

/** True while two-factor authentication is available to the person and off. */
export function useSecurityAttention(): boolean {
  const { status } = useTwoFactorStatus()
  return !!status && status.supported && !status.enabled
}
