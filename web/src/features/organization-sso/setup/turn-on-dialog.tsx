'use client'

/**
 * The owner's review of a prepared setup: the real values, what turning them on
 * does, and the code that turns them on. Nothing changes between the look and
 * the act: what was seen goes back with the code.
 */

import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Loader2, ShieldCheck, TriangleAlert } from 'lucide-react'

import { TOTP_CODE_LENGTH } from '@/components/security/verification-code-input'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { ToneChip } from '@/components/ui/tone-chip'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { KeyValueList } from '@/features/shared/components/text-layout'
import { useTranslation } from '@/context/i18n-provider'
import { roleName as nameOfRole } from '@/lib/role-key'
import { oidcTestFailureText } from '@/features/sso/lib/test-failure-text'

import { getDraftReview, sendBackDraft, turnOnDraft, useDraftTest } from './api'
import { OwnCodeSteps } from './own-code-steps'
import { isGone, isProofRefusal, refusalCode, refusalText } from './refusals'
import { TurnOnCodeStep } from './turn-on-code-step'
import { PROVIDER_LABEL, type Draft, type DraftReview, type TurnOnWay } from './types'
import { useOwnCode } from './use-own-code'
import { whenText } from './when'

export function TurnOnDialog({
  draft,
  orgName,
  way,
  connected,
  resume = false,
  onClose,
  onChanged,
}: {
  draft: Draft
  orgName: string
  way: TurnOnWay
  /** A connection of the organization signs people in today. */
  connected: boolean
  /** Back from the provider: go on to the next step. */
  resume?: boolean
  onClose: () => void
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const [review, setReview] = useState<DraftReview | null>(null)
  const [code, setCode] = useState('')
  const [codeError, setCodeError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // React state lags a render behind: two submits must not both send the code.
  const sending = useRef(false)

  const gone = useCallback(() => {
    onChanged()
    onClose()
  }, [onChanged, onClose])

  const refused = useCallback(
    (err: unknown) => {
      if (isGone(err)) return gone()
      setError(refusalText(t, err))
      if (refusalCode(err) === 'SET_BY_PLATFORM_ADMINISTRATOR') onChanged()
    },
    [gone, onChanged, t]
  )

  // The latest functions, without reading the review again when they change.
  const refusedRef = useRef(refused)
  useEffect(() => {
    refusedRef.current = refused
  })

  const load = useCallback(async () => {
    try {
      setReview(await getDraftReview(draft.id))
    } catch (err) {
      refusedRef.current(err)
    }
  }, [draft.id])

  useEffect(() => {
    void load()
  }, [load])

  const test = useDraftTest(async () => ({
    ...draft,
    revision: review?.revision ?? draft.revision,
  }))
  const testResult = test.result
  useEffect(() => {
    if (testResult?.status === 'passed') void load()
  }, [testResult, load])

  const testAgain = async () => {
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
      }
    } catch (err) {
      refused(err)
    }
  }

  const act = async (run: () => Promise<unknown>) => {
    if (sending.current) return
    sending.current = true
    setBusy(true)
    setError(null)
    setCodeError(null)
    try {
      await run()
      gone()
    } catch (err) {
      setCode('')
      if (isProofRefusal(err)) setCodeError(refusalText(t, err))
      else {
        refused(err)
        if (refusalCode(err) === 'DRAFT_CHANGED') void load()
      }
    } finally {
      sending.current = false
      setBusy(false)
    }
  }

  // An account with no code of its own sets one up here; its first code turns
  // the connection on.
  const setsUp = way.way !== 'code'
  // Signed in with another organization's connection: the server takes no code.
  const elsewhere = way.way === 'platform' && way.reason === 'other_organization'
  const own = useOwnCode({
    draftId: draft.id,
    way,
    review,
    onReviewRefused: (err) => {
      refused(err)
      if (refusalCode(err) === 'DRAFT_CHANGED') void load()
    },
    onTurnedOn: gone,
  })
  const [leaving, setLeaving] = useState(false)
  const unsaved = own.step === 'done' && own.codes.length > 0

  useEffect(() => {
    if (!unsaved) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [unsaved])

  const resumed = useRef(false)
  const begin = own.begin
  useEffect(() => {
    if (!resume || resumed.current || !review) return
    resumed.current = true
    // Not signed in again: the review stays, and Continue asks once more.
    if (setsUp && !elsewhere && !way.sign_in_first) begin()
  }, [resume, review, setsUp, elsewhere, way.sign_in_first, begin])

  /** The codes are saved: a turn-on is over, a new phone goes back to it. */
  const saved = () => {
    if (own.newPhone) own.toReview()
    else gone()
  }

  const dismiss = () => {
    if (busy || own.busy) return
    if (unsaved) setLeaving(true)
    else if (own.step === 'done') saved()
    else onClose()
  }

  const tested = review?.test?.status === 'passed'
  const ready = !!review && tested && code.length === TOTP_CODE_LENGTH && !busy
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (setsUp) {
      if (!elsewhere && review && tested && !own.busy) own.begin()
      return
    }
    if (!review || !ready) return
    void act(() =>
      turnOnDraft(draft.id, { revision: review.revision, seen: review.seen, totp: code })
    )
  }

  const signInWith = t('settings.ssoSetup.own.yourProvider', 'Your sign-in provider')
  const provider = review?.provider ?? (draft.provider as DraftReview['provider'])
  const google = provider === 'google_workspace'
  const roleName = (role: string) =>
    ({
      owner: t('settings.ssoSetup.role.owner', 'owner'),
      admin: t('settings.ssoSetup.role.admin', 'administrator'),
      viewer: t('settings.ssoSetup.role.viewer', 'Viewer'),
      member: t('settings.ssoSetup.role.member', 'Member'),
    })[role] ?? nameOfRole(t, role)

  return (
    <Dialog open onOpenChange={(open) => !open && dismiss()}>
      <DialogContent size="md" typingSurface="step-up">
        {own.step !== 'review' ? (
          <OwnCodeSteps
            own={own}
            provider={PROVIDER_LABEL[provider]}
            orgName={orgName}
            reason={way.reason}
            signInWith={signInWith}
            canLosePhone={way.first === 'mail' || way.way === 'platform'}
            onCancel={onClose}
            onSaved={saved}
          />
        ) : (
          <DialogForm onSubmit={submit}>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ShieldCheck className="size-5 shrink-0" aria-hidden />
                {t('settings.ssoSetup.review.title', 'Turn on this {provider} connection?', {
                  provider: PROVIDER_LABEL[provider],
                })}
              </DialogTitle>
              {review && (
                <DialogDescription>
                  {review.prepared_by.name
                    ? t(
                        'settings.ssoSetup.review.preparedBy',
                        'Prepared by {name}, {role}, {when}.',
                        {
                          role: roleName(review.prepared_by.role),
                          when: whenText(t, review.prepared_at),
                          name: review.prepared_by.name,
                        }
                      )
                    : t(
                        'settings.ssoSetup.review.preparedByFormer',
                        'Prepared by {name}, {when}.',
                        {
                          name: t('settings.ssoSetup.review.former', 'a former member'),
                          when: whenText(t, review.prepared_at),
                        }
                      )}
                </DialogDescription>
              )}
            </DialogHeader>

            <DialogBody className="space-y-4">
              {!review && !error && (
                <div className="flex justify-center py-4" role="status" aria-busy="true">
                  <Loader2 className="text-muted-foreground size-5 animate-spin" aria-hidden />
                  <span className="sr-only">{t('components.stepUp.loading', 'Loading')}</span>
                </div>
              )}
              {review && (
                <>
                  <Alert>
                    <TriangleAlert className="size-4" aria-hidden />
                    <AlertDescription>
                      {google
                        ? t(
                            'settings.ssoSetup.review.warnGoogle',
                            "Whoever runs {domain} at Google will decide who enters {org}. Turn it on only if it is your company's domain.",
                            { domain: review.test?.workspace_domain ?? '', org: orgName }
                          )
                        : t(
                            'settings.ssoSetup.review.warnEntra',
                            "Whoever runs this Microsoft directory will decide who enters {org}. Turn it on only if it is your company's directory.",
                            { org: orgName }
                          )}
                    </AlertDescription>
                  </Alert>
                  <KeyValueList
                    items={[
                      google
                        ? {
                            key: 'domain',
                            label: t('settings.ssoSetup.review.domain', 'Workspace domain'),
                            value: <strong>{review.test?.workspace_domain}</strong>,
                          }
                        : {
                            key: 'directory',
                            label: t('settings.ssoSetup.directoryId', 'Directory (tenant) ID'),
                            value: <strong className="font-mono">{review.directory_id}</strong>,
                          },
                      {
                        key: 'client',
                        label: t('settings.ssoSetup.clientId', 'Client ID'),
                        value: <span className="font-mono">{review.client_id}</span>,
                      },
                      ...(review.replaces
                        ? [
                            {
                              key: 'replaces',
                              label: t('settings.ssoSetup.review.replaces', 'Replaces'),
                              value: <span className="font-mono">{review.replaces}</span>,
                            },
                          ]
                        : []),
                      ...(review.kept
                        ? [
                            {
                              key: 'keptDomains',
                              label: t(
                                'settings.ssoSetup.review.keptDomains',
                                'Domains it lets in'
                              ),
                              value: review.kept.domains?.length
                                ? review.kept.domains.join(', ')
                                : t('settings.ssoSetup.review.anyDomain', 'Any domain'),
                            },
                            {
                              key: 'keptAuto',
                              label: t(
                                'settings.ssoSetup.review.withoutInvitation',
                                'Without an invitation'
                              ),
                              value: review.kept.auto_provision
                                ? t('settings.ssoSetup.review.yesAs', 'Yes, as {role}', {
                                    role: roleName(review.kept.role),
                                  })
                                : t('settings.ssoSetup.review.no', 'No'),
                            },
                          ]
                        : []),
                      {
                        key: 'test',
                        label: t('settings.ssoSetup.review.test', 'Test sign-in'),
                        value: (
                          <>
                            {review.test && tested ? (
                              <>
                                <ToneChip
                                  tone="ok"
                                  label={t('settings.ssoSetup.review.passed', 'Passed')}
                                />{' '}
                                {t('settings.ssoSetup.review.testedAs', '{when}, as {account}', {
                                  when: whenText(t, review.test.at),
                                  account: review.test.account,
                                })}
                              </>
                            ) : (
                              t(
                                'settings.ssoSetup.refusal.testNeeded',
                                'Test this setup first. It changed, or the last test is more than 7 days old.'
                              )
                            )}
                            <div>
                              <Button
                                type="button"
                                variant="link"
                                size="inline"
                                disabled={test.phase === 'starting' || test.phase === 'pending'}
                                onClick={() => void testAgain()}
                              >
                                {t('settings.ssoSetup.review.testSelf', 'Test with my own account')}
                              </Button>
                            </div>
                            {testResult?.status === 'failed' && (
                              <FieldError
                                id={`sso-test-${draft.id}`}
                                error={oidcTestFailureText(testResult, PROVIDER_LABEL[provider], t)}
                              />
                            )}
                          </>
                        ),
                      },
                      {
                        key: 'members',
                        label: t(
                          'settings.ssoSetup.review.members',
                          '{count, plural, one {# member} other {# members}}',
                          { count: review.members }
                        ),
                        value: review.sso_required
                          ? t(
                              'settings.ssoSetup.review.required',
                              'Single sign-on is required. Members use this connection to get in.'
                            )
                          : t(
                              'settings.ssoSetup.review.passwords',
                              'Nothing changes. Passwords still work.'
                            ),
                      },
                      {
                        key: 'new',
                        label: t('settings.ssoSetup.review.newPeople', 'New people'),
                        value:
                          review.new_people.domains.length === 0
                            ? t('settings.ssoSetup.review.nobody', 'Only with an invitation.')
                            : t(
                                'settings.ssoSetup.review.anyone',
                                'Anyone with an address at {domains} gets in without an invitation, as {role}',
                                {
                                  role: roleName(review.new_people.role),
                                  domains: review.new_people.domains.join(', '),
                                }
                              ),
                      },
                    ]}
                  />
                  {review.kept && !review.kept.on && (
                    <p className="text-body">
                      {t(
                        'settings.ssoSetup.review.wasOff',
                        'It is off now. Turning on switches it on.'
                      )}
                    </p>
                  )}
                  {elsewhere ? (
                    <p className="text-body">
                      {connected
                        ? t(
                            'settings.ssoSetup.own.useConnection',
                            "Sign in with this organization's connection."
                          )
                        : t(
                            'settings.ssoSetup.own.useOther',
                            "Ask your platform administrator to set up this organization's sign-in. If you have a password or a Microsoft or Google sign-in of your own, sign in with that and continue here."
                          )}
                    </p>
                  ) : setsUp ? (
                    <div className="space-y-1 text-body">
                      <p>
                        {t(
                          'settings.ssoSetup.own.why',
                          'Turning on needs a code from an authenticator app. Your account has none yet, so you set it up in the next step.'
                        )}
                      </p>
                      {way.sign_in_first && (
                        <p>
                          {t(
                            'settings.ssoSetup.own.signin',
                            '{provider} will open for a new sign-in.',
                            { provider: signInWith }
                          )}
                        </p>
                      )}
                      {way.another_owner_can && (
                        <p className="text-muted-foreground text-sm">
                          {t('settings.ssoSetup.own.other', 'Another owner can turn this on too.')}
                        </p>
                      )}
                    </div>
                  ) : (
                    <>
                      <TurnOnCodeStep
                        value={code}
                        onChange={setCode}
                        error={codeError}
                        disabled={busy}
                      />
                      {way.first === 'mail' && (
                        <Button
                          type="button"
                          variant="link"
                          size="inline"
                          disabled={busy}
                          onClick={own.lostPhone}
                        >
                          {t('settings.ssoSetup.own.lost.link', 'Lost your phone?')}
                        </Button>
                      )}
                    </>
                  )}
                </>
              )}
            </DialogBody>
            <DialogSubmitError message={error || own.error} />

            <DialogFooter>
              {review && (
                <Button
                  type="button"
                  variant="ghost"
                  className="sm:me-auto"
                  disabled={busy}
                  onClick={() => void act(() => sendBackDraft(draft.id, review.revision))}
                >
                  {t('settings.ssoSetup.review.sendBack', 'Send back')}
                </Button>
              )}
              <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
                {t('settings.ssoSetup.cancel', 'Cancel')}
              </Button>
              {!elsewhere && (
                <Button type="submit" disabled={setsUp ? !review || !tested || own.busy : !ready}>
                  {(busy || own.busy) && <Loader2 className="size-4 animate-spin" aria-hidden />}
                  {setsUp
                    ? t('settings.ssoSetup.own.go', 'Continue')
                    : t('settings.ssoSetup.review.turnOn', 'Turn on')}
                </Button>
              )}
            </DialogFooter>
          </DialogForm>
        )}
      </DialogContent>
      {leaving && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setLeaving(false)}
          title={t('settings.ssoSetup.own.leaveTitle', 'Close without saving the codes?')}
          desc={t('settings.ssoSetup.own.leaveText', 'They are shown only now.')}
          confirmText={t('settings.ssoSetup.own.leave', 'Close')}
          destructive
          handleConfirm={saved}
        />
      )}
    </Dialog>
  )
}
