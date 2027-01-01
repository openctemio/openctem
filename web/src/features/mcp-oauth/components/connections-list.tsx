'use client'

import { useState, type ReactNode } from 'react'
import {
  Bot,
  ChevronDown,
  ChevronRight,
  Database,
  FileText,
  FileX,
  Loader2,
  ShieldMinus,
  ShieldQuestion,
  Terminal,
  Unplug,
} from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { EmptyState, ErrorState } from '@/features/shared'
import {
  DataTableRowActions,
  type RowAction,
} from '@/features/shared/components/data-table-row-actions'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDateSafe, formatRelative } from '@/lib/format-date'

import { type McpConnection } from '../api/connections'
import { MCP_READ_SCOPE, useMcpLabels } from '../lib/use-mcp-labels'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { useDisplayUser } from '@/hooks/use-display-user'

interface ConnectionsListProps {
  connections: McpConnection[] | undefined
  isLoading: boolean
  /** The list failed to load: shown as an error with Retry, never as empty. */
  error?: unknown
  onRetry?: () => void
  /** Show whose connection each row is (organization view). */
  showUser?: boolean
  onRevoke: (id: string) => Promise<void>
  /** Sets a connection that reads all organization data back to its person's scope. */
  onScope?: (id: string) => Promise<void>
  /** Lets a narrow connection read everything its person may (their own page only). */
  onReadAsMe?: (id: string) => Promise<void>
  /** The viewer reads more than the data given to them directly. */
  readsAll?: boolean
  /** Stops a connection from reading details of findings; it stays connected. */
  onStopDetails?: (id: string) => Promise<void>
  /**
   * The signed-in person, in a list of several people: the switch is theirs
   * alone, and every other row says so. Left out where every row is their own.
   */
  ownUserId?: string
  /** Decides whether an application asks before each change (one's own only). */
  onAskFirst?: (id: string, ask: boolean) => Promise<void>
  /** What the organization does with a change; only "at_once" leaves a choice. */
  organizationChanges?: 'at_once' | 'ask' | 'read_only'
  emptyTitle: string
  emptyDescription: string
  /** The way to connect one, above the list and in its place when it is empty. */
  action?: ReactNode
}

/** Holds a scope that changes something: every other one only reads. */
const canChange = (c: McpConnection) => c.scopes.some((s) => !/[.:]read$/.test(s))

/** One person's connections of one application: those in use, and those behind the fold. */
interface Group {
  key: string
  current: McpConnection[]
  earlier: McpConnection[]
}

/**
 * Each sign-in adds a connection and an application often leaves the one before
 * it. Shown: the newest, and every other used since the newest was made (a
 * second machine in use). The rest fold, and nothing is disconnected.
 */
function groupConnections(connections: McpConnection[]): Group[] {
  const groups = new Map<string, McpConnection[]>()
  for (const c of connections) {
    const key = JSON.stringify([c.client_id, c.user_id])
    const group = groups.get(key)
    if (group) group.push(c)
    else groups.set(key, [c])
  }
  return [...groups].map(([key, group]) => {
    const [newest, ...rest] = [...group].sort(
      (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id.localeCompare(a.id)
    )
    const since = Date.parse(newest.created_at)
    const inUse = (c: McpConnection) => !!c.last_used_at && Date.parse(c.last_used_at) > since
    return {
      key,
      current: [newest, ...rest.filter(inUse)],
      earlier: rest.filter((c) => !inUse(c)),
    }
  })
}

/** Rows shown at first, and added by each "Show more". */
const STEP = 20

/**
 * Connected AI applications (RFC-062 §12): which application, where it is
 * published, what it may read, since when, last use, and a disconnect that
 * ends the connection at once. Shared by the person's own page and the
 * organization view.
 */
export function ConnectionsList({
  connections,
  isLoading,
  error,
  onRetry,
  showUser = false,
  onRevoke,
  onScope,
  onReadAsMe,
  readsAll = false,
  onStopDetails,
  ownUserId,
  onAskFirst,
  organizationChanges = 'at_once',
  emptyTitle,
  emptyDescription,
  action,
}: ConnectionsListProps) {
  const { t } = useTranslation()
  const me = useDisplayUser()?.id
  const [pending, setPending] = useState<McpConnection | null>(null)
  const [busy, setBusy] = useState(false)
  const [scoping, setScoping] = useState<string | null>(null)
  const [asking, setAsking] = useState<string | null>(null)
  const [widening, setWidening] = useState<string | null>(null)
  const [shown, setShown] = useState(STEP)
  const [unfolded, setUnfolded] = useState<ReadonlySet<string>>(new Set())

  if (isLoading) {
    return (
      <div className="space-y-2">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
      </div>
    )
  }
  if (error && !connections) {
    return (
      <ErrorState
        title={t('mcp.connections.loadFailed', 'connected applications')}
        error={error}
        onRetry={onRetry}
      />
    )
  }
  if (!connections || connections.length === 0) {
    return (
      <EmptyState icon={Bot} title={emptyTitle} description={emptyDescription} action={action} />
    )
  }

  const stopDetails = async (c: McpConnection) => {
    if (!onStopDetails) return
    setScoping(c.id)
    try {
      await onStopDetails(c.id)
      toast.success(
        t('mcp.connections.detailsStopped', '{name} no longer reads details of findings', {
          name: c.client_name,
        })
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('mcp.connections.limitFailed', 'Could not limit the application'))
      )
    } finally {
      setScoping(null)
    }
  }

  const confirm = async () => {
    if (!pending) return
    setBusy(true)
    try {
      await onRevoke(pending.id)
      toast.success(
        t('mcp.connections.disconnected', '{name} disconnected', { name: pending.client_name })
      )
      setPending(null)
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('mcp.connections.disconnectFailed', 'Could not disconnect the application')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  const limit = async (c: McpConnection) => {
    if (!onScope) return
    setScoping(c.id)
    try {
      await onScope(c.id)
      toast.success(
        t('mcp.connections.limited', '{name} now reads only the data scope of its person', {
          name: c.client_name,
        })
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('mcp.connections.limitFailed', 'Could not limit the application'))
      )
    } finally {
      setScoping(null)
    }
  }

  /** Reads only what was given directly while its person reads more. */
  const narrow = (c: McpConnection) =>
    !!onReadAsMe && readsAll && c.follows_person === false && !c.full_data

  const readAsMe = async (c: McpConnection) => {
    if (!onReadAsMe) return
    setWidening(c.id)
    try {
      await onReadAsMe(c.id)
      toast.success(
        t('mcp.connections.widened', '{name} now reads everything you may read', {
          name: c.client_name,
        })
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('mcp.connections.widenFailed', 'Could not change the application'))
      )
    } finally {
      setWidening(null)
    }
  }

  const askFirst = async (c: McpConnection, ask: boolean) => {
    if (!onAskFirst) return
    setAsking(c.id)
    try {
      await onAskFirst(c.id, ask)
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('mcp.connections.askFirstFailed', 'Could not change the application')
        )
      )
    } finally {
      setAsking(null)
    }
  }

  /** Whether it asks before each change: the person's switch, or a line where there is no choice. */
  const changes = (c: McpConnection) => {
    if (!canChange(c) || c.asks_first === undefined || organizationChanges === 'read_only')
      return null
    const line = (text: string) => <p className="text-muted-foreground text-xs">{text}</p>
    if (organizationChanges === 'ask')
      return line(
        t('mcp.connections.organizationAsks', 'Your organization asks before each change')
      )
    if (ownUserId !== undefined && c.user_id !== ownUserId)
      return line(
        c.asks_first
          ? t(
              'mcp.connections.asksFirstTheirs',
              'Asks before each change. Only its person can change this.'
            )
          : t(
              'mcp.connections.runsTheirs',
              'Does not ask before each change. Only its person can change this.'
            )
      )
    if (!onAskFirst)
      return c.asks_first ? line(t('mcp.connections.asksFirst', 'Asks before each change')) : null
    const label = t('mcp.connections.askFirst', 'Ask before each change')
    return (
      <label className="flex min-h-9 w-fit items-center gap-2 text-sm">
        <Switch
          checked={c.asks_first}
          disabled={asking === c.id}
          onCheckedChange={(on) => void askFirst(c, on)}
          aria-label={`${label}, ${c.client_name}`}
        />
        {label}
      </label>
    )
  }

  // One row menu, as on the other lists: limiting to the person's own data
  // (only for a connection that reads everything) and disconnecting.
  const rowActions = (c: McpConnection): RowAction[] => [
    ...(c.full_data && onScope
      ? [
          {
            label: t('mcp.connections.limit', 'Limit to own data'),
            icon: scoping === c.id ? Loader2 : ShieldMinus,
            disabled: scoping === c.id,
            onClick: () => void limit(c),
          },
        ]
      : []),
    ...(c.finding_details && onStopDetails
      ? [
          {
            label: t('mcp.connections.stopDetails', 'Stop details of findings'),
            icon: scoping === c.id ? Loader2 : FileX,
            disabled: scoping === c.id,
            onClick: () => void stopDetails(c),
          },
        ]
      : []),
    {
      label: t('mcp.connections.disconnect', 'Disconnect'),
      icon: Unplug,
      destructive: true,
      separatorBefore: !!((c.full_data && onScope) || (c.finding_details && onStopDetails)),
      onClick: () => setPending(c),
    },
  ]

  // Several people can use one application: the question says whose it is.
  const person = (c: McpConnection) => (showUser ? c.user_name || c.user_email : undefined)
  const whose = pending && pending.user_id !== me ? person(pending) : undefined

  const groups = groupConnections(connections)
  const toggle = (key: string) =>
    setUnfolded((open) => {
      const next = new Set(open)
      if (!next.delete(key)) next.add(key)
      return next
    })

  const row = (c: McpConnection) => (
    <li key={c.id} className="flex items-start justify-between gap-3 p-4">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium break-words">{c.client_name}</span>
          {c.flow === 'device' ? (
            <Badge variant="outline" className="gap-1">
              <Terminal className="h-3 w-3" aria-hidden />
              {t('mcp.connections.terminal', 'Terminal sign-in')}
            </Badge>
          ) : c.client_kind === 'dynamic' ? (
            <Badge variant="outline" className="gap-1">
              <ShieldQuestion className="h-3 w-3" aria-hidden />
              {t('mcp.client.unverified', 'Unverified')}
            </Badge>
          ) : c.client_host ? (
            <span className="text-muted-foreground text-xs">
              {t('mcp.client.publishedBy', 'Published by {host}', { host: c.client_host })}
            </span>
          ) : (
            <span className="text-muted-foreground text-xs">
              {t('mcp.client.registeredByOrg', 'Registered by your organization')}
            </span>
          )}
          {(c.follows_person || c.full_data) && (
            <Badge variant="outline" className="gap-1">
              <Database className="h-3 w-3" aria-hidden />
              {t('mcp.connections.fullData', 'Reads what its person reads')}
            </Badge>
          )}
          {narrow(c) && (
            <Badge variant="outline" className="gap-1">
              <ShieldMinus className="h-3 w-3" aria-hidden />
              {t('mcp.connections.narrow', 'Reads only your own data')}
            </Badge>
          )}
          {c.finding_details && (
            <Badge variant="outline" className="gap-1">
              <FileText className="h-3 w-3" aria-hidden />
              {t('mcp.connections.details', 'Details of findings')}
            </Badge>
          )}
        </div>
        {showUser && <p className="text-muted-foreground text-sm break-words">{person(c)}</p>}
        <ScopeBadges scopes={c.scopes} />
        {narrow(c) && (
          <Button
            variant="outline"
            size="sm"
            disabled={widening === c.id}
            onClick={() => void readAsMe(c)}
          >
            {widening === c.id && <Loader2 className="animate-spin" aria-hidden />}
            {t('mcp.connections.readAsMe', 'Read everything I may read')}
          </Button>
        )}
        {changes(c)}
        <p className="text-muted-foreground text-xs">
          {[
            t('mcp.connections.connectedOn', 'Connected {date}', {
              date: formatDateSafe(c.created_at),
            }),
            c.last_used_at
              ? c.last_used_ip
                ? t('mcp.connections.lastUsedFrom', 'last used {when} from {ip}', {
                    when: formatRelative(c.last_used_at),
                    ip: c.last_used_ip,
                  })
                : t('mcp.connections.lastUsed', 'last used {when}', {
                    when: formatRelative(c.last_used_at),
                  })
              : t('mcp.connections.neverUsed', 'never used'),
            t('mcp.connections.endsOn', 'ends {date}', {
              date: formatDateSafe(c.expires_at),
            }),
          ].join(', ')}
        </p>
      </div>
      <div className="shrink-0">
        <DataTableRowActions
          title={c.client_name}
          label={t('mcp.connections.actionsFor', 'Actions for {name}', {
            name: c.client_name,
          })}
          actions={rowActions(c)}
        />
      </div>
    </li>
  )

  const fold = ({ key, current, earlier }: Group) => {
    const open = unfolded.has(key)
    const text =
      earlier.length === 1
        ? t('mcp.connections.earlier.one', '1 earlier connection, not used since')
        : t('mcp.connections.earlier', '{count} earlier connections, not used since', {
            count: earlier.length,
          })
    const Chevron = open ? ChevronDown : ChevronRight
    return (
      <li key={`fold ${key}`} className="px-2 py-1">
        <Button
          variant="ghost"
          size="sm"
          className="text-muted-foreground h-auto min-h-9 text-left whitespace-normal"
          aria-expanded={open}
          aria-label={`${text}, ${current[0].client_name}`}
          onClick={() => toggle(key)}
        >
          <Chevron aria-hidden />
          {text}
        </Button>
      </li>
    )
  }

  return (
    <>
      {action && <div className="flex justify-end">{action}</div>}
      <ul className="divide-y rounded-md border">
        {groups
          .slice(0, shown)
          .flatMap((group) => [
            ...group.current.map(row),
            ...(group.earlier.length > 0 ? [fold(group)] : []),
            ...(unfolded.has(group.key) ? group.earlier.map(row) : []),
          ])}
      </ul>
      {groups.length > shown && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <p className="text-cap text-muted-foreground">
            {t('mcp.connections.shownOf', '{shown} of {total}', {
              shown,
              total: groups.length,
            })}
          </p>
          <Button variant="outline" onClick={() => setShown((n) => n + STEP)}>
            {t('mcp.connections.showMore', 'Show {count} more', {
              count: Math.min(STEP, groups.length - shown),
            })}
          </Button>
        </div>
      )}

      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(open) => !open && !busy && setPending(null)}
        destructive
        title={
          whose
            ? t('mcp.connections.disconnectTitleOf', 'Disconnect {app} of {name}?', {
                app: pending?.client_name ?? '',
                name: whose,
              })
            : t('mcp.connections.disconnectTitle', 'Disconnect {name}?', {
                name: pending?.client_name ?? '',
              })
        }
        desc={t(
          'mcp.connections.disconnectDesc',
          'It loses access at once. To use it again, connect it again from the application.'
        )}
        confirmText={
          <>
            {busy && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden />}
            {t('mcp.connections.disconnect', 'Disconnect')}
          </>
        }
        isLoading={busy}
        handleConfirm={() => confirm()}
      />
    </>
  )
}

/**
 * What the connection may do. "Read for you" covers the narrower reading, so
 * those are left out beside it; without it the row says what it reads only.
 */
function ScopeBadges({ scopes }: { scopes: string[] }) {
  const { t } = useTranslation()
  const { scopeShort } = useMcpLabels()
  const wide = scopes.includes(MCP_READ_SCOPE)
  const reads = wide ? [MCP_READ_SCOPE] : scopes.filter((s) => s.endsWith('.read'))
  const acts = scopes.filter((s) => s !== MCP_READ_SCOPE && !s.endsWith('.read'))
  const badge = (s: string) => (
    <Badge key={s} variant="secondary" className="text-xs">
      {scopeShort(s)}
    </Badge>
  )
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {reads.length > 0 && (
        <div className="flex flex-wrap items-center gap-1">
          {!wide && (
            <span className="text-muted-foreground text-xs">
              {t('mcp.connections.readsOnly', 'Reads only:')}
            </span>
          )}
          {reads.map(badge)}
        </div>
      )}
      {acts.length > 0 && <div className="flex flex-wrap gap-1">{acts.map(badge)}</div>}
    </div>
  )
}
