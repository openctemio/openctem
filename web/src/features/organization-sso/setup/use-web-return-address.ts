'use client'

import useSWR from 'swr'

import { getSSOCallbackUrl } from '@/features/sso/actions/sso-auth-actions'

import type { SSOProvider } from './types'

/**
 * The return address this web server would send to the provider; undefined
 * while it loads, '' when it cannot say.
 */
export function useWebReturnAddress(provider: SSOProvider): string | undefined {
  const { data, error } = useSWR(`sso-callback-url:${provider}`, () => getSSOCallbackUrl(provider))
  return error ? '' : data
}
