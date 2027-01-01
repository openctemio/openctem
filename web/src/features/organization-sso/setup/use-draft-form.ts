'use client'

/** The values and the actions of the setup form; the dialog only lays them out. */

import { useEffect, useState } from 'react'

import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError } from '@/lib/api/error-handler'

import { isSecretId, parseReply, type ParsedReply } from '../lib/parse-reply'
import { createDraft, updateDraft, useDraftTest } from './api'
import { isGone, refusalCode, refusalText } from './refusals'
import type { Draft, DraftValues, SSOProvider } from './types'

export function useDraftForm({
  provider,
  draft,
  onChanged,
  onClose,
}: {
  provider: SSOProvider
  /** The setup being edited, as the page has it now. */
  draft: Draft | undefined
  onChanged: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const microsoft = provider === 'entra_id'
  const [directoryId, setDirectoryId] = useState(draft?.directory_id ?? '')
  const [clientId, setClientId] = useState(draft?.client_id ?? '')
  const [secret, setSecret] = useState('')
  const [expiresOn, setExpiresOn] = useState(draft?.client_secret_expires_on ?? '')
  const [paste, setPaste] = useState<Exclude<ParsedReply, { kind: 'value' }> | null>(null)
  const [error, setError] = useState<string | null>(null)
  /** What the last save answered, ahead of the page's own reading. */
  const [saved, setSaved] = useState<Draft | null>(null)
  const [adopting, setAdopting] = useState(false)
  const [dismissed, setDismissed] = useState<string | null>(null)

  const current = saved ?? draft

  // Somebody else's setup for this provider was found: take its values.
  useEffect(() => {
    if (!adopting || !draft) return
    setDirectoryId(draft.directory_id)
    setClientId(draft.client_id)
    setExpiresOn(draft.client_secret_expires_on ?? '')
    setAdopting(false)
  }, [adopting, draft])

  const keepsSecret =
    !!current &&
    current.client_id === clientId.trim() &&
    (!microsoft || current.directory_id === directoryId.trim())

  const googleIdWrong =
    !microsoft && !!clientId.trim() && !clientId.trim().endsWith('.apps.googleusercontent.com')

  const complete =
    !!clientId.trim() &&
    (!microsoft || !!directoryId.trim()) &&
    (!!secret || keepsSecret) &&
    !googleIdWrong

  const save = async () => {
    const values: DraftValues = {
      client_id: clientId.trim(),
      ...(microsoft && { directory_id: directoryId.trim() }),
      ...(secret && { client_secret: secret }),
      ...(microsoft && expiresOn && { client_secret_expires_on: expiresOn }),
    }
    const next = current
      ? await updateDraft(current.id, current.revision, values)
      : await createDraft(provider, values)
    setSaved(next)
    setSecret('')
    return next
  }

  const test = useDraftTest(save)
  const { result } = test

  useEffect(() => {
    if (result?.status !== 'passed') return
    onChanged()
    onClose()
    // Once per result, not when the page's callbacks change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [result])

  const submit = async () => {
    setError(null)
    try {
      const outcome = await test.start()
      if (outcome === 'popup_blocked') {
        setError(
          t(
            'admin.samlTest.popupBlocked',
            'The test opens in a pop-up. Allow pop-ups for this page and test again.'
          )
        )
      } else if (outcome !== 'started') {
        setError(
          t(
            'settings.ssoSetup.address.missing',
            "The server's public address is not set correctly. Ask your platform administrator to give APP_URL and NEXT_PUBLIC_APP_URL the same value."
          )
        )
      }
    } catch (err) {
      setSecret('')
      const code = refusalCode(err)
      if (isGone(err)) {
        onChanged()
        onClose()
        return
      }
      setError(refusalText(t, err))
      if (code === 'DRAFT_EXISTS') setAdopting(true)
      if (code === 'DRAFT_CHANGED' || code === 'DRAFT_EXISTS') setSaved(null)
      if (err instanceof ApiClientError && (err.statusCode === 409 || err.statusCode === 403)) {
        onChanged()
      }
    }
  }

  /** A whole reply pasted into an ID field fills the fields it names. */
  const pasteReply = (text: string): boolean => {
    const parsed = parseReply(text, provider)
    if (parsed.kind === 'value') {
      setPaste(null)
      return false
    }
    setPaste(parsed)
    if (parsed.kind === 'fill') {
      if (microsoft && parsed.directoryId) setDirectoryId(parsed.directoryId)
      if (parsed.clientId) setClientId(parsed.clientId)
      if (microsoft && parsed.expiresOn) setExpiresOn(parsed.expiresOn)
    }
    return true
  }

  return {
    directoryId,
    setDirectoryId,
    clientId,
    setClientId,
    secret,
    setSecret,
    expiresOn,
    setExpiresOn,
    paste,
    pasteReply,
    error,
    keepsSecret,
    googleIdWrong,
    secretIsId: isSecretId(secret),
    complete,
    submit,
    phase: test.phase,
    stopTest: test.cancel,
    failure: result?.status === 'failed' && result.test_id !== dismissed ? result : null,
    dismissFailure: () => setDismissed(result?.test_id ?? null),
  }
}
