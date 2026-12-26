'use client'

/**
 * Cloudflare Turnstile check for the public sign-up forms (registration,
 * request access). Rendered only when the API reports a site key
 * (/auth/providers captcha_site_key); the API then requires the token
 * (CAPTCHA_TURNSTILE_SECRET). The script is added by this bundle, which the
 * CSP trusts through its nonce ('strict-dynamic'); its iframe is allowed by
 * frame-src https://challenges.cloudflare.com.
 */

import { useCallback, useEffect, useRef, useState } from 'react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'

const SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'

/** How long the check may take to appear before the page says it did not. */
const LOAD_TIMEOUT_MS = 12_000

interface TurnstileApi {
  render: (el: HTMLElement, opts: Record<string, unknown>) => string
  reset: (id?: string) => void
  remove: (id: string) => void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

let scriptPromise: Promise<void> | null = null

function loadScript(): Promise<void> {
  if (typeof window === 'undefined') return Promise.resolve()
  if (window.turnstile) return Promise.resolve()
  if (!scriptPromise) {
    scriptPromise = new Promise((resolve, reject) => {
      const s = document.createElement('script')
      s.src = SCRIPT_SRC
      s.async = true
      s.onload = () => resolve()
      s.onerror = () => {
        scriptPromise = null
        s.remove()
        reject(new Error('turnstile script failed to load'))
      }
      document.head.appendChild(s)
    })
  }
  return scriptPromise
}

export interface TurnstileWidgetProps {
  siteKey: string
  /** The token once the check passes; '' when it expires or fails. */
  onToken: (token: string) => void
  /** Bump to get a fresh token (a token works once). */
  resetSignal?: number
  /** What else helps on this page when the check does not load. */
  failureHint?: string
}

/**
 * When the check does not load (blocked, no answer, a site key the service
 * refuses) it says so and what to do. It never passes a token by itself: the
 * API keeps refusing without one.
 */
export function TurnstileWidget({
  siteKey,
  onToken,
  resetSignal = 0,
  failureHint,
}: TurnstileWidgetProps) {
  const { t, locale } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const widgetId = useRef<string | null>(null)
  const onTokenRef = useRef(onToken)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    onTokenRef.current = onToken
  }, [onToken])

  useEffect(() => {
    let cancelled = false
    const fail = () => {
      if (cancelled) return
      setFailed(true)
      onTokenRef.current('')
    }
    const timer = setTimeout(fail, LOAD_TIMEOUT_MS)
    loadScript()
      .then(() => {
        clearTimeout(timer)
        if (cancelled || !box.current) return
        if (!window.turnstile) return fail()
        setFailed(false)
        widgetId.current = window.turnstile.render(box.current, {
          sitekey: siteKey,
          language: locale,
          callback: (token: string) => {
            setFailed(false)
            onTokenRef.current(token)
          },
          'expired-callback': () => onTokenRef.current(''),
          'error-callback': fail,
        })
      })
      .catch(() => {
        clearTimeout(timer)
        fail()
      })
    return () => {
      cancelled = true
      clearTimeout(timer)
      if (widgetId.current && window.turnstile) window.turnstile.remove(widgetId.current)
      widgetId.current = null
    }
  }, [siteKey, locale, attempt])

  const again = useCallback(() => {
    // A script that never answered is given up: the next one starts clean.
    if (!window.turnstile) {
      scriptPromise = null
      document.head.querySelector(`script[src="${SCRIPT_SRC}"]`)?.remove()
    }
    setFailed(false)
    setAttempt((n) => n + 1)
  }, [])

  useEffect(() => {
    if (resetSignal && widgetId.current && window.turnstile) {
      window.turnstile.reset(widgetId.current)
      onTokenRef.current('')
    }
  }, [resetSignal])

  return (
    <div role="group" aria-label={t('auth.captcha.label', 'Security check')} className="space-y-2">
      <div ref={box} className={failed ? undefined : 'min-h-[65px]'} />
      {failed && (
        <div role="alert" className="space-y-2 text-dense">
          <p className="text-destructive">
            {t(
              'auth.captcha.notLoaded',
              'The security check could not be loaded. Allow challenges.cloudflare.com in your network and browser, then load it again. If that does not help, tell your administrator.'
            )}
          </p>
          {failureHint && <p className="text-muted-foreground">{failureHint}</p>}
          <Button type="button" variant="outline" size="sm" onClick={again}>
            {t('auth.captcha.loadAgain', 'Load the check again')}
          </Button>
        </div>
      )}
    </div>
  )
}
