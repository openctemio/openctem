'use client'

import { useState } from 'react'
import { AlertTriangle, CheckCircle2, CircleDashed, Loader2, XCircle } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatTime } from '@/lib/app-locale'
import { formatRelative } from '@/lib/format-date'

import { fetchMyConnections, type McpConnection, type McpConnectionList } from '../api/connections'
import type { TroubleId } from './trouble-list'

type CheckState = 'ok' | 'fail' | 'idle'

interface Result {
  discovery: CheckState
  device: CheckState
  /** The address the server publishes, when it is not the one in use. */
  published?: string
}

/**
 * "Test connection": checks from this browser that the server's sign-in
 * discovery answers (what every client reads first) and that terminal
 * sign-in with a code is offered, then shows the newest connection the
 * person has, so after setting a client up they see it arrive. It also says
 * when the server publishes another address than the one in use. A check that
 * fails leads to its entry in the list of what to do.
 */
export function ConnectionTest({
  endpoint,
  mcpOff = false,
  onRead,
  onTrouble,
  onSignInAgain,
  onOtherMachine,
}: {
  /** The address applications are told to use. */
  endpoint?: string
  mcpOff?: boolean
  /** The person's connections, as just read. */
  onRead?: (mine: McpConnection[]) => void
  onTrouble?: (id: TroubleId) => void
  /** Back to the sign-in for another machine, for one that never arrived. */
  onSignInAgain?: () => void
  /** To the steps for another machine, where the page shows those for this computer. */
  onOtherMachine?: () => void
} = {}) {
  const { t } = useTranslation()
  const [mine, setMine] = useState<McpConnection[]>([])
  const [lost, setLost] = useState<McpConnectionList['not_received']>()
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<Result | null>(null)

  const run = async () => {
    setRunning(true)
    const next: Result = { discovery: 'fail', device: 'fail' }
    try {
      // Each address has its own description: the shared one, or the one of
      // the chosen organization.
      const path = endpoint ? new URL(endpoint, window.location.origin).pathname : '/api/v1/mcp'
      const prm = await fetch(`/.well-known/oauth-protected-resource${path}`, {
        credentials: 'omit',
      })
      const as = await fetch('/.well-known/oauth-authorization-server', { credentials: 'omit' })
      if (prm.ok && as.ok) {
        next.discovery = 'ok'
        const { resource } = (await prm.json()) as { resource?: string }
        if (endpoint && resource && resource !== endpoint) next.published = resource
        const doc = (await as.json()) as { device_authorization_endpoint?: string }
        next.device = doc.device_authorization_endpoint ? 'ok' : 'fail'
      }
    } catch {
      // Network failure: both checks stay failed.
    }
    try {
      const answer = await fetchMyConnections()
      const list = answer.data ?? []
      setLost(answer.not_received)
      setMine(list)
      onRead?.(list)
    } catch {
      // The connection row stays empty; the two checks above still show.
    }
    setResult(next)
    setRunning(false)
  }

  const newest = [...mine].sort((a, b) => b.created_at.localeCompare(a.created_at))[0]

  return (
    <div className="space-y-3">
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => void run()}
        disabled={running}
      >
        {running && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
        {result ? t('mcp.test.again', 'Test again') : t('mcp.test.run', 'Test connection')}
      </Button>
      {result && lost && (
        <Alert role="status">
          <AlertTriangle className="text-warning" aria-hidden />
          <AlertDescription className="space-y-3">
            <p>
              {t(
                'mcp.test.notReceived',
                'You allowed {client} at {time}, but the application has not received it.',
                {
                  client: lost.client_name,
                  time: formatTime(lost.allowed_at, { hour: '2-digit', minute: '2-digit' }),
                }
              )}{' '}
              {onSignInAgain
                ? t(
                    'mcp.test.signInAgain',
                    'Sign in again: paste the address of the failed page within 1 minute, or keep the SSH session open.'
                  )
                : t('mcp.test.elsewhere', 'Does it run on another machine than this browser?')}
            </p>
            {(onSignInAgain ?? onOtherMachine) && (
              <Button type="button" size="sm" onClick={onSignInAgain ?? onOtherMachine}>
                {onSignInAgain
                  ? t('mcp.test.back', 'Back to the sign-in')
                  : t('mcp.trouble.waitingLink', 'Steps for another machine')}
              </Button>
            )}
          </AlertDescription>
        </Alert>
      )}
      {result && (
        <ul className="space-y-1.5 text-sm" role="status">
          {mcpOff && (
            // The sign-in answers below are true, but every MCP request is
            // refused while the organization's policy is Off: say that first.
            <Row
              state="fail"
              text={t(
                'mcp.test.serverOff',
                'The MCP server is turned off for this organization: every request is refused until an owner turns it on under Policy.'
              )}
            />
          )}
          <Row
            state={result.discovery}
            text={
              result.discovery === 'ok'
                ? t('mcp.test.discoveryOk', 'The server answers: clients can find how to sign in.')
                : t(
                    'mcp.test.discoveryFail',
                    'The sign-in discovery did not answer from this browser. Check the address and any proxy in between.'
                  )
            }
            onFix={
              result.discovery === 'fail' && onTrouble ? () => onTrouble('address') : undefined
            }
          />
          {result.published && (
            <Row
              state="fail"
              text={t(
                'mcp.test.otherAddress',
                'The server accepts only {published}, not the address on this page.',
                { published: result.published }
              )}
              onFix={onTrouble ? () => onTrouble('address') : undefined}
            />
          )}
          <Row
            state={result.device}
            text={
              result.device === 'ok'
                ? t('mcp.test.deviceOk', 'Terminal sign-in with a code is offered.')
                : t('mcp.test.deviceFail', 'Terminal sign-in with a code is not offered.')
            }
          />
          <Row
            state={newest ? 'ok' : 'idle'}
            text={
              newest
                ? t('mcp.test.latest', 'Your newest connection: {client}, connected {when}.', {
                    client: newest.client_name,
                    when: formatRelative(newest.created_at),
                  })
                : t('mcp.test.none', 'Nothing is connected yet. Sign in, then test again.')
            }
          />
        </ul>
      )}
    </div>
  )
}

function Row({ state, text, onFix }: { state: CheckState; text: string; onFix?: () => void }) {
  const { t } = useTranslation()
  const Icon = state === 'ok' ? CheckCircle2 : state === 'fail' ? XCircle : CircleDashed
  const tone =
    state === 'ok'
      ? 'text-success'
      : state === 'fail'
        ? 'text-destructive'
        : 'text-muted-foreground'
  return (
    <li className="flex items-start gap-2">
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${tone}`} aria-hidden />
      <span>
        {text}
        {onFix && (
          <Button type="button" variant="link" size="inline" className="ms-1.5" onClick={onFix}>
            {t('mcp.trouble.show', 'See what to do')}
          </Button>
        )}
      </span>
    </li>
  )
}
