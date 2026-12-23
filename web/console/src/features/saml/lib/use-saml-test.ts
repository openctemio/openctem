'use client'

/**
 * The test sign-in of an identity provider setup (SAML here, OpenID Connect in
 * features/sso/lib/oidc-test.ts): starts a test with the draft values,
 * posts the one-time token into a popup cut off from this page, then polls the
 * result every 2 seconds until it is no longer pending or 10 minutes have
 * passed. The test never signs anyone in: it reads back only what the identity
 * provider sent. Cancelling, finishing and leaving the page all stop the
 * polling. They close a popup that is still on the console's own page; once it
 * has gone to another site this page has no hold on it any more, and the last
 * page it shows says that it can be closed.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import { SAML_TEST_WINDOW } from '@console/lib/saml-test-window'
import {
  getSamlTest,
  startSamlTest,
  type SamlTestDraft,
  type SamlTestResult,
} from './saml-metadata'

export const POLL_MS = 2000
export const TEST_TIMEOUT_MS = 10 * 60 * 1000
const MAX_POLL_ERRORS = 3
const POPUP_NAME = 'openctem-saml-test'
const FORM_WAIT_MS = 50
const FORM_TIMEOUT_MS = 10_000

export type SamlTestPhase = 'idle' | 'starting' | 'pending' | 'done'

/** The draft values a test covers, as one comparable string. */
export function samlDraftKey(d: SamlTestDraft): string {
  return JSON.stringify([d.idp_entity_id.trim(), d.idp_sso_url.trim(), d.idp_certificate.trim()])
}

/**
 * Opens the popup on the console's own empty form page and cuts its link back
 * to this page at once (opener = null), before any other site loads in it: the
 * identity provider page can then neither read nor navigate the console. It
 * must run inside the click handler, or the browser blocks the popup. The form
 * page has its own policy, because this page's one lets a form go only to the
 * console (lib/saml-test-window.ts).
 */
export function openDetachedPopup(): Window | null {
  const w = window.open(SAML_TEST_WINDOW, POPUP_NAME, 'popup,width=520,height=720')
  if (!w) return null
  w.opener = null
  return w
}

/** The popup's form once its page has loaded; null while it has not, or when it was closed. */
function popupForm(w: Window): HTMLFormElement | null {
  try {
    if (w.location.pathname !== SAML_TEST_WINDOW || w.document.readyState !== 'complete')
      return null
    return w.document.querySelector('form')
  } catch {
    return null
  }
}

/** Where a SAML test starts, below the app's origin. */
const SAML_TEST_PATH = /^\/api\/v1\/auth\/saml\/[A-Za-z0-9_-]+\/test$/

/**
 * Starts the test in the popup with a POST: the token travels in the body of
 * the form page's own form, never in an address, and is not kept. The post
 * goes to the app origin the console server is configured with (the form page
 * names it) and to nothing else: an answer that names another origin or path is
 * refused. Waits for the page to load; throws when it does not.
 */
export async function submitTestToken(
  w: Window,
  address: string,
  token: string,
  idpUrl: string,
  path: RegExp = SAML_TEST_PATH
): Promise<'sent' | 'app_url' | 'idp_http'> {
  let form = popupForm(w)
  for (let waited = 0; !form; waited += FORM_WAIT_MS) {
    if (w.closed || waited >= FORM_TIMEOUT_MS) throw new Error('the test window did not open')
    await new Promise((resolve) => setTimeout(resolve, FORM_WAIT_MS))
    form = popupForm(w)
  }
  const origin = form.dataset.appOrigin ?? ''
  const target = new URL(address)
  if (!origin || target.origin !== origin) return 'app_url'
  if (!path.test(target.pathname)) throw new Error('unexpected test address')
  // The form page's policy follows the app's scheme (lib/saml-test-window.ts).
  if (origin.startsWith('https:') && /^http:/i.test(idpUrl.trim())) return 'idp_http'
  const input = form.querySelector<HTMLInputElement>('input[name="token"]')
  if (!input) throw new Error('the test window did not open')
  form.action = origin + target.pathname
  input.value = token
  form.submit()
  return 'sent'
}

/** app_url: the console server's app address is missing or not the API's. */
export type StartOutcome = 'started' | 'popup_blocked' | 'app_url' | 'idp_http'

/** What a kind of test needs: how to start it, read it and compare its values. */
export interface SignInTestKind<D, R> {
  start: (draft: D) => Promise<{ test_id: string; url: string; token: string }>
  read: (testId: string) => Promise<R>
  keyOf: (draft: D) => string
  /** The provider's address, when the draft names one ('' otherwise). */
  idpUrl: (draft: D) => string
  /** Where the token may be posted, below the app's origin. */
  path: RegExp
  failed: (testId: string, reason: 'internal' | 'timeout') => R
}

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

export function useSignInTest<D, R extends { status: string }>(kind: SignInTestKind<D, R>) {
  const kindRef = useRef(kind)
  useEffect(() => {
    kindRef.current = kind
  })
  const [phase, setPhase] = useState<SamlTestPhase>('idle')
  const [result, setResult] = useState<R | null>(null)
  /** The draft values that passed, to compare with the draft as it is now. */
  const [passedKey, setPassedKey] = useState<string | null>(null)
  /** The draft values the shown result is for. */
  const [resultKey, setResultKey] = useState<string | null>(null)
  const generation = useRef(0)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const popup = useRef<Window | null>(null)

  const stop = useCallback(() => {
    generation.current += 1
    if (timer.current) clearTimeout(timer.current)
    timer.current = null
    const w = popup.current
    popup.current = null
    if (w && !w.closed) w.close()
  }, [])

  useEffect(() => stop, [stop])

  /** Must run inside the click handler: the popup is opened before the request. */
  const start = useCallback(
    async (draft: D): Promise<StartOutcome> => {
      stop()
      const gen = generation.current
      const test = kindRef.current
      const key = test.keyOf(draft)
      const w = openDetachedPopup()
      if (!w) {
        setPhase('idle')
        return 'popup_blocked'
      }
      popup.current = w
      setResult(null)
      setPhase('starting')
      try {
        const started = await test.start(draft)
        if (gen !== generation.current) return 'started'
        const sent = await submitTestToken(
          w,
          started.url,
          started.token,
          test.idpUrl(draft),
          test.path
        )
        if (gen !== generation.current) return 'started'
        if (sent !== 'sent') {
          stop()
          setPhase('idle')
          return sent
        }
        setPhase('pending')
        const deadline = Date.now() + TEST_TIMEOUT_MS
        let errors = 0
        const finish = (r: R) => {
          stop()
          setResult(r)
          setResultKey(key)
          setPhase('done')
          if (r.status === 'passed') setPassedKey(key)
        }
        const poll = async () => {
          if (gen !== generation.current) return
          try {
            const r = await test.read(started.test_id)
            if (gen !== generation.current) return
            errors = 0
            if (r.status !== 'pending') return finish(r)
          } catch {
            if (gen !== generation.current) return
            errors += 1
            if (errors >= MAX_POLL_ERRORS) {
              return finish(test.failed(started.test_id, 'internal'))
            }
          }
          if (Date.now() >= deadline) {
            return finish(test.failed(started.test_id, 'timeout'))
          }
          timer.current = setTimeout(() => void poll(), POLL_MS)
        }
        timer.current = setTimeout(() => void poll(), POLL_MS)
        return 'started'
      } catch (e) {
        if (gen === generation.current) {
          stop()
          setPhase('idle')
        }
        throw e
      }
    },
    [stop]
  )

  const cancel = useCallback(() => {
    stop()
    setPhase('idle')
  }, [stop])

  return { phase, result, resultKey, passedKey, start, cancel }
}
