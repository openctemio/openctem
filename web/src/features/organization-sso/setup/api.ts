'use client'

import { del, get, post, put } from '@/lib/api/client'
import { userEndpoints } from '@/lib/api/endpoints'
import { useSignInTest } from '@/features/sso/lib/sign-in-test'
import type { SignInTestResult } from '@/features/sso/lib/test-failure-text'

import { ORGANIZATION_SSO_ENDPOINT } from '../api/endpoint'
import type { Draft, DraftReview, DraftValues, SSOProvider } from './types'

const DRAFTS = `${ORGANIZATION_SSO_ENDPOINT}/drafts`
const DRAFT_TESTS = `${ORGANIZATION_SSO_ENDPOINT}/draft-tests`
const draft = (id: string) => `${DRAFTS}/${encodeURIComponent(id)}`

export const createDraft = (provider: SSOProvider, values: DraftValues) =>
  post<Draft>(DRAFTS, { provider, ...values })
export const updateDraft = (id: string, revision: number, values: DraftValues) =>
  put<Draft>(draft(id), { ...values, revision })
export const discardDraft = (id: string, revision: number) =>
  del<void>(`${draft(id)}?revision=${revision}`)
export const getDraftReview = (id: string) => get<DraftReview>(`${draft(id)}/review`)
export const sendBackDraft = (id: string, revision: number) =>
  post<Draft>(`${draft(id)}/reject`, { revision })
export const turnOnDraft = (
  id: string,
  body: { revision: number; seen: string; totp: string; set_up?: boolean }
) => post<TurnOnResult>(`${draft(id)}/turn-on`, body)

/**
 * With `set_up`: the authenticator is on even when the connection was refused.
 * One the account already had gets no recovery codes.
 */
export interface TurnOnResult {
  connection: { id: string } | null
  authenticator_activated?: boolean
  recovery_codes?: string[]
  refused?: string | null
}

type Setup = { secret: string; otpauth_uri: string }
/** The account has an authenticator already: its code is asked for, no new key. */
type CodeSetup = Setup | { existing: true }

export const requestEmailCode = () =>
  post<{ expires_at: string }>(userEndpoints.twoFactorEmailCode())
export const startCodeSetup = (proof: { email_code: string } | { setup_code: string }) =>
  post<CodeSetup>(userEndpoints.twoFactorSetup(), proof)
export const startNewPhone = (
  proof: ({ email_code: string } | { setup_code: string }) & { code: string }
) => post<Setup>(userEndpoints.twoFactorReplaceStart(), proof)
export const confirmNewPhone = (code: string) =>
  post<{ recovery_codes: string[] }>(userEndpoints.twoFactorReplaceComplete(), { code })

const startDraftTest = (id: string, revision: number) =>
  post<{ test_id: string; url: string; token: string }>(`${draft(id)}/tests`, { revision })

const TEST_PATH = /^\/api\/v1\/auth\/sso-test\/[a-z_]+$/

/**
 * The test sign-in of a draft. `save` writes the draft first; it runs after the
 * window is open, so the browser still sees the click.
 */
export function useDraftTest(save: () => Promise<Draft>) {
  return useSignInTest<void, SignInTestResult>({
    start: async () => {
      const saved = await save()
      return startDraftTest(saved.id, saved.revision)
    },
    read: (testId: string) => get<SignInTestResult>(`${DRAFT_TESTS}/${encodeURIComponent(testId)}`),
    keyOf: () => '',
    // Microsoft and Google are https only.
    idpUrl: () => '',
    path: TEST_PATH,
    failed: (test_id: string, reason: 'internal' | 'timeout') => ({
      test_id,
      status: 'failed' as const,
      reason,
    }),
  })
}
