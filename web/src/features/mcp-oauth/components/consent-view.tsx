'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  ShieldCheck,
  ShieldQuestion,
  Terminal,
  X,
} from 'lucide-react'

import { EntryActions, EntryCard, EntryHeader, EntryLinkProblem } from '@/components/entry'
import Link from '@/components/link'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useOwnAccess } from '@/features/ai-access/api/use-ai-access'
import { NoAIAccess } from '@/features/ai-access/components/no-ai-access'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, useCanMutate, useHasPermission } from '@/lib/permissions'
import { ErrorState } from '@/features/shared/components/error-state'
import { OrganizationChooser } from '@/features/tenant/components/organization-chooser'
import { refreshSession } from '@/lib/api/client'
import { isOrganizationMismatch } from '@/lib/api/organization-mismatch'
import { notifyTenantChanged, tenantChangedTo } from '@/lib/tenant-epoch'
import { KeyValueList } from '@/features/shared/components/text-layout'

import { allowPublisher, requestPublisherAccess } from '../api/access-requests'
import {
  type AccessLevel,
  approveConsent,
  ConsentError,
  type ConsentRequest,
  denyConsent,
  fetchConsentRequest,
  isRequestId,
} from '../api/consent'
import { TERMINAL_CLIENT_ID } from '../lib/client-snippets'
import { returnsToThisComputer } from '../lib/other-machine'
import { useMcpLabels } from '../lib/use-mcp-labels'
import { useOrganizationChoice } from '../lib/use-organization-choice'
import { whyNotAllow } from '../lib/why-not-allow'
import { formatDate, formatDateTime } from '@/lib/app-locale'
import { BreakText } from '@/features/shared/components/break-text'
import { AccessChoice, requestAtLevel } from './access-choice'
import { ConsentScopes } from './consent-scopes'
import { OrganizationRefused } from './organization-refused'
import { Folded, PasteBack } from './setup-parts'

interface ConsentViewProps {
  requestId: string | null
}

/**
 * The consent page of the MCP authorization server (RFC-062 §6). It names
 * the application, where it is published, where the browser goes back to
 * and the organization, so a person can recognize an application pretending
 * to be another one, and lists the access in plain words. When the
 * organization has not approved the application's publisher, a member can
 * ask an administrator, and someone who may change the policy can approve
 * the publisher right here.
 */
export function ConsentView({ requestId }: ConsentViewProps) {
  const { t } = useTranslation()
  const { clientKind, blockedMessage } = useMcpLabels()
  const {
    data: ownAccess,
    error: accessError,
    isLoading: readingAccess,
    mutate: readAccess,
  } = useOwnAccess(true)
  const canTurnOn = useCanMutate('PUT /api/v1/mcp-access/settings')
  const mayOpenGuide = useHasPermission(Permission.ApiKeysRead)
  const [request, setRequest] = useState<ConsentRequest | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [deciding, setDeciding] = useState<'approve' | 'deny' | null>(null)
  const [asking, setAsking] = useState(false)
  const [asked, setAsked] = useState(false)
  const [confirmAllow, setConfirmAllow] = useState(false)
  const [allowing, setAllowing] = useState(false)
  const [reload, setReload] = useState(0)
  const [findingDetails, setDetails] = useState(false)
  const [wideRead, setWideRead] = useState(false)
  // null: the person did not touch the box, which starts as their last connection was.
  const [askEach, setAskEach] = useState<boolean | null>(null)
  const [level, setLevel] = useState<AccessLevel | ''>('')
  // A terminal sign-in has nowhere to send the browser: the page says so.
  const [done, setDone] = useState<'approved' | 'denied' | null>(null)
  // Another tab changed the organization between showing it and Allow.
  const [movedElsewhere, setMovedElsewhere] = useState(false)
  const { currentTenant, tenantId, tenants, isSwitching, refused, notes, choose } =
    useOrganizationChoice(() => {
      setError(null)
      setMovedElsewhere(false)
    })

  const validId = isRequestId(requestId)
  const unavailable = t('mcp.consent.unavailable', 'This request is no longer available.')
  const otherOrganization = t(
    'mcp.consent.otherOrganization',
    'You cannot open the organization of this address. Get the right address on the Connect an app page'
  )
  // The server's sentence; for the address of another organization, our own.
  const refusalText = useCallback(
    (e: unknown, fallback: string) => {
      if (!(e instanceof ConsentError)) return fallback
      if (e.code === 'organization_mismatch') return otherOrganization
      return e.message || fallback
    },
    [otherOrganization]
  )

  // Read the request in the session's current organization; again after a
  // switch, since what is granted depends on the organization.
  useEffect(() => {
    if (!validId || !tenantId) {
      setLoading(false)
      return
    }
    let cancelled = false
    setLoading(true)
    setError(null)
    // The choice never carries over to another organization or request.
    setDetails(false)
    setAskEach(null)
    fetchConsentRequest(requestId)
      .then((r) => {
        if (cancelled) return
        setRequest(r)
        setWideRead(r.wide_read === true)
        setLevel(r.access_level ?? '')
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(refusalText(e, unavailable))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [requestId, validId, tenantId, reload, unavailable, refusalText])

  const asksWideRead = request?.wide_read_available === true
  const chosen = useMemo(() => request && requestAtLevel(request, level), [request, level])
  const grantable = useMemo(() => chosen?.scopes.filter((s) => s.granted) ?? [], [chosen])
  const hasWrite = useMemo(() => grantable.some((s) => s.write), [grantable])
  const offersAsking = hasWrite && request?.changes === 'at_once'
  const asksEach = askEach ?? request?.asks_already ?? false

  const decide = useCallback(
    async (decision: 'approve' | 'deny') => {
      if (!validId) return
      setDeciding(decision)
      setError(null)
      setMovedElsewhere(false)
      try {
        const to =
          decision === 'approve'
            ? await approveConsent(requestId, {
                findingDetails,
                ...(asksWideRead ? { wideRead } : {}),
                ...(level ? { accessLevel: level } : {}),
                ...(offersAsking ? { askBeforeChanges: asksEach } : {}),
              })
            : await denyConsent(requestId)
        if (to === '') {
          setDone(decision === 'approve' ? 'approved' : 'denied')
          setDeciding(null)
          return
        }
        window.location.assign(to)
      } catch (e: unknown) {
        setDeciding(null)
        if (
          e instanceof ConsentError &&
          isOrganizationMismatch({ statusCode: e.status, code: e.code })
        ) {
          // Nothing was sent. Follow the session, then the person looks and presses again.
          setMovedElsewhere(true)
          if (tenantChangedTo()) notifyTenantChanged()
          else await refreshSession({ force: true })
          return
        }
        setError(refusalText(e, t('mcp.consent.failed', 'Could not complete the request.')))
      }
    },
    [
      requestId,
      validId,
      findingDetails,
      asksWideRead,
      wideRead,
      level,
      offersAsking,
      asksEach,
      t,
      refusalText,
    ]
  )

  const ask = async () => {
    if (!validId) return
    setAsking(true)
    setError(null)
    try {
      await requestPublisherAccess(requestId)
      setAsked(true)
    } catch (e: unknown) {
      setError(getErrorMessage(e, t('mcp.consent.requestFailed', 'Could not send the request.')))
    } finally {
      setAsking(false)
    }
  }

  const allow = async () => {
    if (!validId) return
    setAllowing(true)
    setError(null)
    try {
      await allowPublisher(requestId)
      setConfirmAllow(false)
      setReload((n) => n + 1)
    } catch (e: unknown) {
      setError(getErrorMessage(e, t('mcp.consent.allowFailed', 'Could not approve the publisher.')))
    } finally {
      setAllowing(false)
    }
  }

  if (!validId) {
    return (
      <Unavailable
        message={t('mcp.consent.invalidLink', 'This link is not a valid connection request.')}
      />
    )
  }
  if (!tenantId) {
    return (
      <Unavailable
        message={t(
          'mcp.consent.noOrganization',
          'Choose an organization first: sign in again or pick one from the organization list, then open the link again.'
        )}
      />
    )
  }
  if (loading) {
    return (
      <EntryCard aria-busy="true">
        <Skeleton className="h-8 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-4 w-5/6" />
        <Skeleton className="h-4 w-4/6" />
      </EntryCard>
    )
  }
  if (!request) {
    return <Unavailable message={error ?? unavailable} />
  }
  if (done) {
    return (
      <TerminalDone
        approved={done === 'approved'}
        client={request.client_id === TERMINAL_CLIENT_ID ? null : request.client_name}
        org={currentTenant?.name ?? t('mcp.consent.yourOrganization', 'your organization')}
      />
    )
  }

  const verified = request.verified
  const blocked = request.blocked
  const host = request.client_host
  const orgName = currentTenant?.name ?? t('mcp.consent.yourOrganization', 'your organization')
  const allowPublisherLabel = t('mcp.consent.allowPublisher', 'Allow {host} for {org}', {
    host: host ?? '',
    org: orgName,
  })
  const requested = asked || !!request.access_requested
  const device = request.flow === 'device'
  // One reason at a time, with words for each; none while it can be allowed.
  const why = whyNotAllow({
    request: chosen ?? request,
    role: ownAccess?.role,
    accessRead: !!ownAccess || !!accessError || !readingAccess,
  })
  const reading = !why && !ownAccess
  const pasteBack =
    !device && !why && returnsToThisComputer(request.redirect_uri, request.redirect_host)

  return (
    <EntryCard>
      <EntryHeader
        className="break-words"
        title={
          device && request.client_id === TERMINAL_CLIENT_ID
            ? t('mcp.consent.device.title', 'Connect a terminal to {product}?')
            : t('mcp.consent.title', 'Connect {client} to {product}?', {
                client: request.client_name,
              })
        }
      />
      <div className="text-body text-muted-foreground flex flex-wrap items-center gap-2">
        {device ? (
          <>
            <Terminal className="h-4 w-4 text-warning" aria-hidden />
            <span>{t('mcp.consent.device.kind', 'A terminal asked to connect with a code')}</span>
          </>
        ) : (
          <>
            {verified ? (
              <ShieldCheck className="h-4 w-4 text-muted-foreground" aria-hidden />
            ) : (
              <ShieldQuestion className="h-4 w-4 text-warning" aria-hidden />
            )}
            <span>{clientKind(request.client_kind, host)}</span>
            {!verified && (
              <Badge variant="outline">{t('mcp.client.unverified', 'Unverified')}</Badge>
            )}
          </>
        )}
      </div>
      {(request.document === 'stored' || request.document === 'shipped') && (
        <p className="text-sm text-muted-foreground">
          {t(
            'mcp.consent.documentCopy',
            "This server could not read the publisher's page. It used the description from {date}.",
            { date: formatDate(request.document_date, { dateStyle: 'medium', timeZone: 'UTC' }) }
          )}
        </p>
      )}

      <div className="flex flex-col gap-3.5">
        <section aria-labelledby="consent-org" className="space-y-2">
          <h2 id="consent-org" className="text-sm font-medium">
            {t('mcp.consent.organization', 'Organization')}
          </h2>
          {request.organization_fixed ? (
            <>
              <div className="bg-muted rounded-md border px-3 py-2">
                {/* No list to choose from: only the name. */}
                <OrganizationChooser
                  organizations={[]}
                  value={tenantId}
                  currentId={tenantId}
                  fallbackName={orgName}
                  onChange={() => {}}
                />
              </div>
              <p className="text-xs text-muted-foreground">
                {t(
                  'mcp.consent.addressOrganization',
                  'The address you gave {client} belongs to this organization.',
                  { client: request.client_name }
                )}
              </p>
            </>
          ) : (
            <OrganizationChooser
              organizations={tenants}
              value={refused?.id ?? tenantId}
              currentId={tenantId}
              fallbackName={orgName}
              notes={notes}
              onChange={(id) => void choose(id)}
              disabled={isSwitching || deciding !== null}
            />
          )}
          {!request.organization_fixed && tenants.length > 1 && !refused && (
            <p className="text-xs text-muted-foreground">
              {t(
                'mcp.consent.seesOnly',
                '{client} sees only {org}. Changing it here also changes your other {product} tabs.',
                { client: request.client_name, org: orgName }
              )}
            </p>
          )}
        </section>

        {refused && (
          <OrganizationRefused
            organization={tenants.find((o) => o.id === refused.id)}
            code={refused.code}
            returnTo={`/oauth/consent?request=${requestId}`}
          />
        )}

        {!refused && (
          <>
            <section aria-labelledby="consent-scopes" className="space-y-2">
              <h2 id="consent-scopes" className="text-sm font-medium">
                {t('mcp.consent.scopesHeading', 'It will be able to, as you:')}
              </h2>
              {level && request.access_levels && (
                <AccessChoice
                  levels={request.access_levels}
                  value={level}
                  onChange={setLevel}
                  verified={verified}
                  hasWork={request.work?.agreed === true}
                  labelledBy="consent-scopes"
                />
              )}
              <ConsentScopes
                request={chosen ?? request}
                wideRead={wideRead}
                onWideRead={setWideRead}
                disabled={deciding !== null}
              />
              <p className="text-xs text-muted-foreground">
                {t(
                  'mcp.consent.seesWhatYouSee',
                  'Reads what you can read in the console, and loses access when you do. You can disconnect it at any time.'
                )}
              </p>
            </section>

            {request.finding_details_unavailable && (
              <p className="text-xs text-muted-foreground">
                {t(
                  'mcp.consent.detailsUnverified',
                  'This application will not get details and evidence of findings: nobody has checked who publishes it.'
                )}
              </p>
            )}

            {request.finding_details_available && (
              <section aria-labelledby="consent-details" className="space-y-2">
                <div className="flex items-start gap-3 rounded-md border p-3">
                  <Checkbox
                    id="consent-details-option"
                    checked={findingDetails}
                    onCheckedChange={(v) => setDetails(v === true)}
                    disabled={deciding !== null}
                    className="mt-0.5"
                    aria-describedby="consent-details-desc"
                  />
                  <div className="space-y-1">
                    <label
                      id="consent-details"
                      htmlFor="consent-details-option"
                      className="text-sm font-medium"
                    >
                      {t('mcp.consent.details', 'Allow details and evidence of findings')}
                    </label>
                    <p id="consent-details-desc" className="text-xs text-muted-foreground">
                      {t(
                        'mcp.consent.detailsDesc',
                        'Descriptions, comments, history, addresses, code, data flow and recorded requests go to this application and its AI model.'
                      )}{' '}
                      {t(
                        'mcp.details.leakedSecrets',
                        'For a leaked secret, the lines around it are sent with its value hidden.'
                      )}{' '}
                      {t(
                        'mcp.details.warning',
                        'Login data is removed first, and most passwords written in ordinary words, but not all. Do not write passwords into texts. Host names stay readable, and what was sent cannot be taken back.'
                      )}
                    </p>
                  </div>
                </div>
              </section>
            )}

            {device ? (
              <DeviceOrigin request={request} />
            ) : (
              <section aria-labelledby="consent-return" className="space-y-1">
                <h2 id="consent-return" className="text-sm font-medium">
                  {t('mcp.consent.returnTo', 'You will be sent back to')}
                </h2>
                <p className="[overflow-wrap:anywhere] font-mono text-sm">
                  <BreakText>{request.redirect_host}</BreakText>
                </p>
              </section>
            )}
            {device && (
              <Alert variant="destructive">
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>
                  {t('mcp.consent.device.warningTitle', 'Did you start this sign-in yourself?')}
                </AlertTitle>
                <AlertDescription>
                  {t(
                    'mcp.consent.device.warning',
                    'Allow only if you typed this code from your own terminal in the last few minutes. If someone sent you the code or asked you to enter it, choose Cancel: allowing would give them your access.'
                  )}
                </AlertDescription>
              </Alert>
            )}

            {request.loopback_only && (
              <Alert>
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>
                  {t('mcp.consent.loopbackTitle', 'Only continue if you started this')}
                </AlertTitle>
                <AlertDescription>
                  {t(
                    'mcp.consent.loopbackDesc',
                    'This application runs on your own computer. Any program on it could use the same name. Continue only if you just asked {client} to connect.',
                    { client: request.client_name }
                  )}
                </AlertDescription>
              </Alert>
            )}
            {blocked && (
              <Alert variant={request.requestable ? 'default' : 'destructive'}>
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>
                  {blocked === 'mcp_disabled'
                    ? t('mcp.consent.blockedDisabledTitle', 'AI assistants are turned off')
                    : t(
                        'mcp.consent.blockedTitle',
                        'Your organization has not approved this application'
                      )}
                </AlertTitle>
                {/* min-w-0: the one-line action below must not widen the alert's grid
                column past a phone screen; its label truncates instead, and the
                full text stays its accessible name, its tooltip and the confirm
                dialog's text. */}
                <AlertDescription className="min-w-0 space-y-3">
                  <p className="break-words">
                    {blockedMessage(blocked, request.client_kind, host)}
                  </p>
                  {blocked === 'mcp_disabled' && canTurnOn && (
                    <Button asChild size="sm" variant="outline">
                      <Link href="/settings/mcp?tab=policy">
                        {t('mcp.off.turnOn', 'Turn on in Policy')}
                      </Link>
                    </Button>
                  )}
                  {/* Outline, no icon: the teal Allow below stays the screen's one filled action. */}
                  {request.requestable && request.can_allow && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="max-w-full"
                      title={allowPublisherLabel}
                      onClick={() => setConfirmAllow(true)}
                      disabled={allowing}
                    >
                      <span className="truncate">{allowPublisherLabel}</span>
                    </Button>
                  )}
                  {request.requestable &&
                    !request.can_allow &&
                    (requested ? (
                      <p className="flex items-start gap-2 font-medium" role="status">
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-success"
                          aria-hidden
                        />
                        {t(
                          'mcp.consent.requestSent',
                          'Request sent. Your administrators were notified; connect again after they approve it.'
                        )}
                      </p>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void ask()}
                        disabled={asking}
                      >
                        {asking && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
                        {t('mcp.consent.requestAccess', 'Request access')}
                      </Button>
                    ))}
                </AlertDescription>
              </Alert>
            )}
            {why === 'noAI' && <NoAIAccess />}
            {why === 'accessUnread' && (
              <ErrorState
                title={t('mcp.consent.ownAccess', 'Your AI access')}
                error={accessError}
                onRetry={() => void readAccess()}
              />
            )}
            {!verified && !blocked && !device && (
              <Alert variant="destructive">
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>
                  {t('mcp.consent.unverifiedTitle', 'Unverified application')}
                </AlertTitle>
                <AlertDescription>
                  {t(
                    'mcp.consent.unverifiedDesc',
                    'Nobody vouches for this application’s name. Continue only if you trust where it came from.'
                  )}
                </AlertDescription>
              </Alert>
            )}
            {hasWrite && (
              <Alert variant="destructive">
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>
                  {t('mcp.consent.writeTitle', 'This application can change data')}
                </AlertTitle>
                <AlertDescription>
                  {request.changes === 'ask'
                    ? t(
                        'mcp.consent.confirmEach',
                        'Your organization requires your approval in {product} for each change.'
                      )
                    : request.changes === 'at_once'
                      ? asksEach
                        ? t('mcp.consent.changesAsked', 'It asks you before each change.')
                        : t('mcp.consent.changesAtOnce', 'It makes changes at once, in your name.')
                      : t(
                          'mcp.consent.changesOff',
                          'Your organization lets AI applications only read for now.'
                        )}
                </AlertDescription>
              </Alert>
            )}
            {offersAsking && (
              <div className="flex items-start gap-3 rounded-md border p-3">
                <Checkbox
                  id="consent-ask-each"
                  checked={asksEach}
                  onCheckedChange={(v) => setAskEach(v === true)}
                  disabled={deciding !== null}
                  className="mt-0.5"
                  aria-describedby={
                    request.asks_already && asksEach ? 'consent-ask-each-desc' : undefined
                  }
                />
                <div className="space-y-1">
                  <label htmlFor="consent-ask-each" className="text-sm font-medium">
                    {t('mcp.consent.askEach', 'Ask me before each change')}
                  </label>
                  {request.asks_already && asksEach && (
                    <p id="consent-ask-each-desc" className="text-xs text-muted-foreground">
                      {t(
                        'mcp.consent.asksAlready',
                        'On because you chose this for your last connection. Clear it if you no longer want it.'
                      )}
                    </p>
                  )}
                </div>
              </div>
            )}
            {(why === 'noneAllowed' || why === 'nothingAsked') && (
              <Alert>
                <AlertDescription>
                  {why === 'noneAllowed'
                    ? t(
                        'mcp.consent.nothingToGrant',
                        "Your role or your organization's AI policy allows none of what this application asks for. Ask an administrator."
                      )
                    : t(
                        'mcp.consent.nothingAsked',
                        'This application asks for nothing you can allow here.'
                      )}
                </AlertDescription>
              </Alert>
            )}
            {movedElsewhere && (
              <Alert role="status">
                <AlertTriangle className="h-4 w-4" />
                <AlertDescription>
                  {t(
                    'mcp.consent.movedElsewhere',
                    'The organization was changed in another tab. Check the name, then press Allow.'
                  )}
                </AlertDescription>
              </Alert>
            )}
          </>
        )}
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {pasteBack && !refused && (
          <Folded title={t('mcp.consent.otherMachine', 'Is the application on another machine?')}>
            <PasteBack />
            {mayOpenGuide && (
              <Button asChild variant="link" size="inline">
                <Link href="/settings/mcp?machine=other&signin=paste" target="_blank">
                  {t('mcp.consent.otherWays', 'Other ways to sign in')}
                  <span className="sr-only">
                    {t('common.link.opensInNewTab', '(opens in a new tab)')}
                  </span>
                </Link>
              </Button>
            )}
          </Folded>
        )}
      </div>

      <EntryActions layout="row">
        <Button
          variant="outline"
          onClick={() => void decide('deny')}
          disabled={deciding !== null || isSwitching}
        >
          {deciding === 'deny' && <Loader2 className="size-4 animate-spin" aria-hidden />}
          {t('mcp.common.cancel', 'Cancel')}
        </Button>
        {why !== 'noAI' && why !== 'accessUnread' && !refused && (
          <Button
            variant="signal"
            onClick={() => void decide('approve')}
            disabled={deciding !== null || isSwitching || reading || !!why}
            aria-busy={reading || undefined}
          >
            {(deciding === 'approve' || reading) && (
              <Loader2 className="size-4 animate-spin" aria-hidden />
            )}
            <span className="truncate">
              {t('mcp.consent.allowFor', 'Allow for {org}', { org: orgName })}
            </span>
          </Button>
        )}
      </EntryActions>

      <ConfirmDialog
        open={confirmAllow}
        onOpenChange={(v) => !v && !allowing && setConfirmAllow(false)}
        title={t('mcp.requests.approveTitle', 'Approve applications published by {host}?', {
          host: host ?? '',
        })}
        desc={t(
          'mcp.requests.approveDesc',
          'Every member can then connect applications whose identity is published on {host}. Each person still approves what it may do, and it never sees more than they can. You can remove the publisher at any time.',
          { host: host ?? '' }
        )}
        confirmText={t('mcp.requests.approve', 'Approve')}
        isLoading={allowing}
        handleConfirm={() => allow()}
      />
    </EntryCard>
  )
}

/**
 * Where a terminal sign-in came from: the address and program that asked,
 * when, and whether this browser is on the same address. A request made
 * from somewhere the person does not recognise is the sign of a code they
 * were talked into entering.
 */
function DeviceOrigin({ request }: { request: ConsentRequest }) {
  const { t } = useTranslation()
  const at = request.requested_at ? new Date(request.requested_at) : null
  return (
    <section aria-labelledby="consent-device-origin" className="space-y-2">
      <h2 id="consent-device-origin" className="text-sm font-medium">
        {t('mcp.consent.device.origin', 'Where the request came from')}
      </h2>
      <KeyValueList
        items={[
          {
            key: 'address',
            label: t('mcp.consent.device.address', 'Address'),
            value: request.requester_ip || t('mcp.consent.device.unknown', 'Unknown'),
            token: true,
          },
          {
            key: 'program',
            label: t('mcp.consent.device.program', 'Program'),
            value: request.requester_user_agent || t('mcp.consent.device.unknown', 'Unknown'),
            token: true,
          },
          ...(at
            ? [
                {
                  key: 'when',
                  label: t('mcp.consent.device.when', 'Asked at'),
                  value: <time dateTime={request.requested_at}>{formatDateTime(at)}</time>,
                },
              ]
            : []),
          {
            key: 'yourAddress',
            label: t('mcp.consent.device.yourAddress', 'Your address'),
            value: (
              <span className="flex flex-wrap items-center gap-2">
                <span className="break-all font-mono">{request.your_ip || '-'}</span>
                {request.same_address ? (
                  <Badge variant="secondary">{t('mcp.consent.device.same', 'Same address')}</Badge>
                ) : (
                  <Badge variant="outline">
                    {t('mcp.consent.device.different', 'Different address')}
                  </Badge>
                )}
              </span>
            ),
          },
        ]}
      />
      {!request.same_address && (
        <p className="text-xs text-muted-foreground">
          {t(
            'mcp.consent.device.differentHint',
            'Expected when the terminal runs on a server or another network. Check that the address is one you know.'
          )}
        </p>
      )}
    </section>
  )
}

function TerminalDone({
  approved,
  client,
  org,
}: {
  approved: boolean
  client: string | null
  org: string
}) {
  const { t } = useTranslation()
  return (
    <EntryCard>
      <EntryHeader
        title={
          <span className="flex items-center gap-2">
            {approved ? (
              <CheckCircle2 className="text-success size-5 shrink-0" aria-hidden />
            ) : (
              <X className="text-muted-foreground size-5 shrink-0" aria-hidden />
            )}
            {!approved
              ? t('mcp.consent.device.refusedTitle', 'Not connected')
              : client
                ? t('mcp.consent.connectedTo', '{client} is connected to {org}', { client, org })
                : t('mcp.consent.terminalConnectedTo', 'The terminal is connected to {org}', {
                    org,
                  })}
          </span>
        }
      />
      <p role="status" className="text-body text-muted-foreground">
        {approved ? (
          <>
            {t(
              'mcp.consent.device.doneDesc',
              'Go back to your terminal: it picks the connection up within a few seconds. You can close this page, and disconnect it any time.'
            )}{' '}
            <Link href="/settings/me/connected-apps" className="underline underline-offset-4">
              {t('mcp.consent.device.doneLink', 'My connected AI apps')}
            </Link>
          </>
        ) : (
          t(
            'mcp.consent.device.refusedDesc',
            'Nothing was shared. The terminal is told the request was refused. You can close this page.'
          )
        )}
      </p>
    </EntryCard>
  )
}

function Unavailable({ message }: { message: string }) {
  const { t } = useTranslation()
  return (
    // A way out of the dead end: nothing was connected.
    <EntryLinkProblem
      title={t('mcp.consent.cannotConnect', 'Cannot connect the application')}
      description={message}
      exit="app"
    />
  )
}
