'use client'

/** The test sign-in of a SAML setup (features/sso/lib/sign-in-test.ts). */

import { useSignInTest } from '@/features/sso/lib/sign-in-test'
import {
  getSamlTest,
  startSamlTest,
  type SamlTestDraft,
  type SamlTestResult,
} from './saml-metadata'

export {
  POLL_MS,
  TEST_TIMEOUT_MS,
  type SignInTestPhase,
  type StartOutcome,
} from '@/features/sso/lib/sign-in-test'

/** The draft values a test covers, as one comparable string. */
export function samlDraftKey(d: SamlTestDraft): string {
  return JSON.stringify([d.idp_entity_id.trim(), d.idp_sso_url.trim(), d.idp_certificate.trim()])
}

/** Where a SAML test starts, below the app's origin. */
const SAML_TEST_PATH = /^\/api\/v1\/auth\/saml\/[A-Za-z0-9_-]+\/test$/

export function useSamlSignInTest(tenantId: string) {
  return useSignInTest<SamlTestDraft, SamlTestResult>({
    start: (draft) => startSamlTest(tenantId, draft),
    read: (testId) => getSamlTest(tenantId, testId),
    keyOf: samlDraftKey,
    idpUrl: (draft) => draft.idp_sso_url,
    path: SAML_TEST_PATH,
    failed: (test_id, reason) => ({ test_id, status: 'failed', reason }),
  })
}
