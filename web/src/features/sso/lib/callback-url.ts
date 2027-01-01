import { env } from '@/lib/env'

import type { SSOProviderType } from '../types/sso.types'

/** Where the identity provider sends a person back after signing in. */
export function ssoCallbackUrl(provider: SSOProviderType): string {
  return `${env.app.url}/auth/sso/callback/${provider}`
}
