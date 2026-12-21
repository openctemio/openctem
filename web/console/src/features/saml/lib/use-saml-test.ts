'use client'

/**
 * The test sign-in of a SAML setup: starts a test with the draft values,
 * posts the one-time token into a popup cut off from this page, then polls the result every 2 seconds
 * until it is no longer pending or 10 minutes have passed, and closes the
 * popup. The test never signs anyone in: it reads back only what the
 * identity provider sent. Cancelling, finishing and leaving the page all
 * stop the polling and close the popup.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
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

export type SamlTestPhase = 'idle' | 'starting' | 'pending' | 'done'

/** The draft values a test covers, as one comparable string. */
export function samlDraftKey(d: SamlTestDraft): string {
  return JSON.stringify([d.idp_entity_id.trim(), d.idp_sso_url.trim(), d.idp_certificate.trim()])
}

/**
 * Opens an empty popup and cuts its link back to this page at once
 * (opener = null), before any other site loads in it: the identity provider
 * page can then neither read nor navigate the console. It must run inside the
 * click handler, or the browser blocks the popup.
 */
export function openDetachedPopup(): Window | null {
  const w = window.open('about:blank', POPUP_NAME, 'popup,width=520,height=720')
  if (!w) return null
  w.opener = null
  return w
}

/**
 * Starts the test in the popup with a POST: the token travels in the body of a
 * form the popup submits itself, never in an address, and is not kept. The
 * popup's own (empty, same-origin) document holds the form, so no window name
 * or opener is needed.
 */
export function submitTestToken(w: Window, url: string, token: string) {
  const doc = w.document
  const form = doc.createElement('form')
  form.method = 'POST'
  form.action = url
  form.target = '_self'
  form.setAttribute('rel', 'noopener noreferrer')
  const input = doc.createElement('input')
  input.type = 'hidden'
  input.name = 'token'
  input.value = token
  form.appendChild(input)
  doc.body.appendChild(form)
  form.submit()
}

export type StartOutcome = 'started' | 'popup_blocked' | 'failed'

export function useSamlSignInTest(tenantId: string) {
  const [phase, setPhase] = useState<SamlTestPhase>('idle')
  const [result, setResult] = useState<SamlTestResult | null>(null)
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
    async (draft: SamlTestDraft): Promise<StartOutcome> => {
      stop()
      const gen = generation.current
      const key = samlDraftKey(draft)
      const w = openDetachedPopup()
      if (!w) {
        setPhase('idle')
        return 'popup_blocked'
      }
      popup.current = w
      setResult(null)
      setPhase('starting')
      try {
        const started = await startSamlTest(tenantId, draft)
        if (gen !== generation.current) return 'started'
        if (!/^https?:\/\//i.test(started.url)) throw new Error('unexpected test address')
        submitTestToken(w, started.url, started.token)
        setPhase('pending')
        const deadline = Date.now() + TEST_TIMEOUT_MS
        let errors = 0
        const finish = (r: SamlTestResult) => {
          stop()
          setResult(r)
          setResultKey(key)
          setPhase('done')
          if (r.status === 'passed') setPassedKey(key)
        }
        const poll = async () => {
          if (gen !== generation.current) return
          try {
            const r = await getSamlTest(tenantId, started.test_id)
            if (gen !== generation.current) return
            errors = 0
            if (r.status !== 'pending') return finish(r)
          } catch {
            if (gen !== generation.current) return
            errors += 1
            if (errors >= MAX_POLL_ERRORS) {
              return finish({
                test_id: started.test_id,
                status: 'failed',
                reason: 'internal',
              })
            }
          }
          if (Date.now() >= deadline) {
            return finish({ test_id: started.test_id, status: 'failed', reason: 'timeout' })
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
    [stop, tenantId]
  )

  const cancel = useCallback(() => {
    stop()
    setPhase('idle')
  }, [stop])

  return { phase, result, resultKey, passedKey, start, cancel }
}
