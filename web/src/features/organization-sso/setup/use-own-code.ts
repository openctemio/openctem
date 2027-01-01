'use client'

/**
 * The steps of an owner who has no authenticator code yet (or lost the phone
 * that had it): prove it by mail or with a setup code, add the app, save the
 * recovery codes. Logic only; the screens are in own-code-steps.tsx.
 *
 * Nothing is kept in the browser: closing starts again at the review.
 */

import { useCallback, useEffect, useRef, useState } from 'react'

import { wrongSetupCodeText } from '@/components/security'
import { useTranslation } from '@/context/i18n-provider'
import { signInAgainAtProvider } from '@/stores/auth-store'

import {
  confirmNewPhone,
  requestEmailCode,
  startCodeSetup,
  startNewPhone,
  turnOnDraft,
} from './api'
import { isProofRefusal, refusalCode, refusalText } from './refusals'
import type { DraftReview, TurnOnWay } from './types'

export type OwnCodeStep = 'review' | 'mail' | 'setup-code' | 'lost' | 'app' | 'done'

/** Seconds before another code can be asked for. */
export const RESEND_AFTER = 60

/** The way back from the provider, to this setup. */
export function turnOnReturnUrl(draftId: string): string {
  const params = new URLSearchParams(window.location.search)
  params.set('turn_on', draftId)
  return `${window.location.pathname}?${params.toString()}`
}

export function useOwnCode({
  draftId,
  way,
  review,
  onReviewRefused,
  onTurnedOn,
}: {
  draftId: string
  way: TurnOnWay
  review: DraftReview | null
  /** A refusal that belongs to the review: the dialog goes back to it. */
  onReviewRefused: (err: unknown) => void
  /** Turned on with no codes to save: nothing is left to show. */
  onTurnedOn: () => void
}) {
  const { t } = useTranslation()
  const [step, setStep] = useState<OwnCodeStep>('review')
  const [newPhone, setNewPhone] = useState(false)
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [wait, setWait] = useState(0)
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null)
  const [existing, setExisting] = useState(false)
  const [codes, setCodes] = useState<string[]>([])
  const [refused, setRefused] = useState<string | null>(null)
  // React state lags a render behind: two submits must not both send a code.
  const sending = useRef(false)

  useEffect(() => {
    if (wait <= 0) return
    const timer = setTimeout(() => setWait((n) => n - 1), 1000)
    return () => clearTimeout(timer)
  }, [wait])

  const go = useCallback((next: OwnCodeStep) => {
    setCode('')
    setError(null)
    setStep(next)
  }, [])

  const run = useCallback(async (act: () => Promise<void>, failed: (err: unknown) => void) => {
    if (sending.current) return
    sending.current = true
    setBusy(true)
    setError(null)
    try {
      await act()
    } catch (err) {
      setCode('')
      failed(err)
    } finally {
      sending.current = false
      setBusy(false)
    }
  }, [])

  const signInAgain = () => signInAgainAtProvider(turnOnReturnUrl(draftId))

  const sendMail = () =>
    run(
      async () => {
        await requestEmailCode()
        setWait(RESEND_AFTER)
        go('mail')
      },
      (err) => {
        if (refusalCode(err) === 'REAUTH_REQUIRED') signInAgain()
        else setError(refusalText(t, err))
      }
    )

  /** From the review. */
  const begin = () => {
    setNewPhone(false)
    if (way.sign_in_first) signInAgain()
    else if (way.way === 'platform') go('setup-code')
    else void sendMail()
  }

  const codeRefused = (err: unknown) => {
    if (refusalCode(err) === 'REAUTH_REQUIRED') signInAgain()
    else if (isProofRefusal(err) && refusalCode(err) !== 'STEP_UP_FAILED') {
      setError(refusalText(t, err))
    } else {
      setError(t('settings.ssoSetup.own.mail.bad', 'This code is wrong or has expired.'))
    }
  }

  const prove = () =>
    run(async () => {
      const proof = step === 'setup-code' ? { setup_code: code } : { email_code: code }
      const answer = newPhone
        ? await startNewPhone({ ...proof, code: recovery })
        : await startCodeSetup(proof)
      const has = 'existing' in answer
      setExisting(has)
      setSetup(has ? null : { secret: answer.secret, uri: answer.otpauth_uri })
      go('app')
    }, codeRefused)

  const confirmApp = () =>
    run(
      async () => {
        if (newPhone) {
          setCodes((await confirmNewPhone(code)).recovery_codes)
        } else {
          if (!review) return
          const result = await turnOnDraft(draftId, {
            revision: review.revision,
            seen: review.seen,
            totp: code,
            set_up: true,
          })
          if (!result.refused && !result.recovery_codes?.length) return onTurnedOn()
          setCodes(result.recovery_codes ?? [])
          setRefused(result.refused ?? null)
        }
        go('done')
      },
      (err) => {
        const refusal = refusalCode(err)
        if (refusal === 'ACCOUNT_LOCKED' || (isProofRefusal(err) && refusal === '')) {
          setError(refusalText(t, err))
        } else if (isProofRefusal(err)) {
          setError(wrongSetupCodeText(t, setup?.uri, { replacing: newPhone }))
        } else {
          go('review')
          onReviewRefused(err)
        }
      }
    )

  return {
    step,
    newPhone,
    code,
    setCode,
    recovery,
    setRecovery,
    error,
    busy,
    wait,
    setup,
    existing,
    codes,
    refused,
    begin,
    sendMail,
    prove,
    confirmApp,
    lostPhone: () => {
      setNewPhone(true)
      setExisting(false)
      setRecovery('')
      go('lost')
    },
    /** The recovery code is in: the mailed code or the setup code comes next. */
    continueLost: () => {
      if (way.reason) go('setup-code')
      else if (way.sign_in_first) signInAgain()
      else void sendMail()
    },
    back: () => go(newPhone && step !== 'lost' ? 'lost' : 'review'),
    toReview: () => {
      setNewPhone(false)
      setCodes([])
      go('review')
    },
  }
}

export type OwnCode = ReturnType<typeof useOwnCode>
