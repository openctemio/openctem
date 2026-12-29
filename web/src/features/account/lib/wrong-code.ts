/** The API refused the authenticator code itself (not the password or the setup). */
export function isWrongCode(err: unknown): boolean {
  return err instanceof Error && (err as Error & { code?: unknown }).code === 'MFA_CODE_INVALID'
}
