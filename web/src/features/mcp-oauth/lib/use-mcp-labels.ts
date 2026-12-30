'use client'

import { useCallback } from 'react'

import { useTranslation } from '@/context/i18n-provider'
import { usePermissionLabel } from '@/lib/use-permission-label'

import type { ClientKind, ConsentBlocked } from '../api/consent'

/** Host-name shape the API accepts for an approved publisher. */
const HOST_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/

/**
 * Normalizes what an administrator typed or pasted as a publisher: a host
 * name, or a URL whose host is taken. Returns null when it is not a host
 * name the API accepts (no wildcard, no single label, at most 253 chars).
 */
export function normalizePublisherHost(input: string): string | null {
  let h = input.trim().toLowerCase()
  if (!h) return null
  if (h.includes('://')) {
    try {
      h = new URL(h).hostname
    } catch {
      return null
    }
  }
  if (h.length > 253 || !HOST_RE.test(h)) return null
  return h
}

/** The comment-adding scope: each comment asks its person first, unless runsCommentsAtOnce. */
export const MCP_COMMENT_SCOPE = 'mcp:findings.comment'

/** The proposal scope: requests the person files through an AI, decided by someone else. */
export const MCP_PROPOSE_SCOPE = 'mcp:findings.propose'

/** Reads whatever its person may read; covers every narrower read scope. */
export const MCP_READ_SCOPE = 'mcp:read'
/** Comments, fixes and requests, without asking each time. */
export const MCP_WORK_SCOPE = 'mcp:work'

/** Works on findings for the person; deletes, approves and scans nothing. */
export const MCP_FINDINGS_WORK_SCOPE = 'mcp:findings.work'

/** Works for the person: whatever they may change. */
export const MCP_WRITE_SCOPE = 'mcp:write'

/** The pentest draft scope: drafts another campaign member confirms. */
export const MCP_PENTEST_DRAFT_SCOPE = 'mcp:pentest.draft'

/** Takes the work its person gives it and reports back. */
export const MCP_WORK_TAKE_SCOPE = 'mcp:work.take'

/** The narrower write scopes each wide one also carries; taking work is in neither. */
const WIDE_WRITES: [wide: string, narrow: string[]][] = [
  [
    MCP_WRITE_SCOPE,
    [
      MCP_COMMENT_SCOPE,
      MCP_PROPOSE_SCOPE,
      MCP_PENTEST_DRAFT_SCOPE,
      MCP_WORK_SCOPE,
      MCP_FINDINGS_WORK_SCOPE,
    ],
  ],
  [MCP_WORK_SCOPE, [MCP_COMMENT_SCOPE, MCP_PROPOSE_SCOPE]],
]

/** The ticked wide scope that already carries this one, whether it is ticked itself or not. */
export function coveringScope(
  { scope, write }: { scope: string; write: boolean },
  ticked: ReadonlySet<string>
): string | undefined {
  if (!write)
    return scope !== MCP_READ_SCOPE && ticked.has(MCP_READ_SCOPE) ? MCP_READ_SCOPE : undefined
  return WIDE_WRITES.find(([wide, narrow]) => ticked.has(wide) && narrow.includes(scope))?.[0]
}

/** Comments ask first until the person allows one of the two scopes that work without asking. */
export const runsCommentsAtOnce = (allowed: string[]) =>
  allowed.includes(MCP_WORK_SCOPE) || allowed.includes(MCP_WRITE_SCOPE)

/** Requests and drafts never ask their person: somebody else decides them. */
export const runsChangesAtOnce = (allowed: string[]) =>
  runsCommentsAtOnce(allowed) ||
  allowed.includes(MCP_PROPOSE_SCOPE) ||
  allowed.includes(MCP_PENTEST_DRAFT_SCOPE)

/**
 * Words for MCP scopes, application identities and policy refusals, in the
 * person's language. Unknown scopes fall back to the server's title or the
 * scope id.
 */
export function useMcpLabels() {
  const { t } = useTranslation()
  const permissionLabel = usePermissionLabel()

  /** Short name for a chip ("Findings"). */
  const scopeShort = useCallback(
    (scope: string): string => {
      switch (scope) {
        case 'mcp:findings.read':
          return t('mcp.scope.findings.short', 'Findings')
        case 'mcp:assets.read':
          return t('mcp.scope.assets.short', 'Assets')
        case 'mcp:paths.read':
          return t('mcp.scope.paths.short', 'Attack paths')
        case 'mcp:compliance.read':
          return t('mcp.scope.compliance.short', 'Compliance')
        case 'mcp:pentest.read':
          return t('mcp.scope.pentest.short', 'Pentest')
        case 'mcp:scope.read':
          return t('mcp.scope.scopeCheck.short', 'Scope check')
        case 'mcp:tasks.read':
          return t('mcp.scope.tasks.short', 'Tasks')
        case MCP_READ_SCOPE:
          return t('mcp.scope.read.short', 'Read for you')
        case MCP_COMMENT_SCOPE:
          return t('mcp.scope.comment.short', 'Comments')
        case MCP_PROPOSE_SCOPE:
          return t('mcp.scope.propose.short', 'Proposals')
        case MCP_WORK_SCOPE:
          return t('mcp.scope.work.short', 'Everyday work')
        case MCP_FINDINGS_WORK_SCOPE:
          return t('mcp.scope.findingsWork.short', 'Work on findings')
        case MCP_WRITE_SCOPE:
          return t('mcp.scope.write.short', 'Work for you')
        case MCP_WORK_TAKE_SCOPE:
          return t('mcp.scope.workTake.short', 'Work you give it')
        case MCP_PENTEST_DRAFT_SCOPE:
          return t('mcp.scope.pentestDraft.short', 'Pentest drafts')
        default:
          return permissionLabel(scope)
      }
    },
    [t, permissionLabel]
  )

  /** What a read scope covers, as words inside a sentence. */
  const scopePart = useCallback(
    (scope: string): string => {
      switch (scope) {
        case 'mcp:assets.read':
          return t('mcp.scope.assets.part', 'assets')
        case 'mcp:compliance.read':
          return t('mcp.scope.compliance.part', 'compliance')
        case 'mcp:findings.read':
          return t('mcp.scope.findings.part', 'findings')
        case 'mcp:paths.read':
          return t('mcp.scope.paths.part', 'attack paths')
        case 'mcp:pentest.read':
          return t('mcp.scope.pentest.part', 'pentest campaigns')
        case 'mcp:scope.read':
          return t('mcp.scope.scopeCheck.part', 'scope')
        case 'mcp:tasks.read':
          return t('mcp.scope.tasks.part', 'remediation tasks')
        default:
          return scopeShort(scope)
      }
    },
    [t, scopeShort]
  )

  /** What the scope lets an application do, in a sentence. */
  const scopeTitle = useCallback(
    (scope: string, fallback?: string): string => {
      switch (scope) {
        case 'mcp:findings.read':
          return t(
            'mcp.scope.findings.title',
            'Read findings, vulnerabilities, priorities and remediation groups'
          )
        case 'mcp:assets.read':
          return t('mcp.scope.assets.title', 'Read assets')
        case 'mcp:paths.read':
          return t('mcp.scope.paths.title', 'Read attack paths')
        case 'mcp:compliance.read':
          return t('mcp.scope.compliance.title', 'Read compliance posture')
        case 'mcp:pentest.read':
          return t(
            'mcp.scope.pentest.title',
            'Read pentest campaigns, findings, retests and templates'
          )
        case 'mcp:scope.read':
          return t(
            'mcp.scope.scopeCheck.title',
            'Check whether a target is inside your authorized testing scope, read only'
          )
        case 'mcp:tasks.read':
          return t('mcp.scope.tasks.title', 'Read remediation tasks')
        case MCP_READ_SCOPE:
          return t('mcp.scope.read.title', 'Read what you may read yourself')
        case MCP_COMMENT_SCOPE:
          return t('mcp.scope.comment.title', 'Add comments to findings')
        case MCP_PROPOSE_SCOPE:
          return t(
            'mcp.scope.propose.title',
            'Propose false positives and accepted risks, each decided by another person'
          )
        case MCP_WORK_SCOPE:
          return t('mcp.scope.work.title', 'Comment, report fixes, send requests')
        case MCP_FINDINGS_WORK_SCOPE:
          return t('mcp.scope.findingsWork.title', 'Work on findings for you')
        case MCP_WRITE_SCOPE:
          return t('mcp.scope.write.title', 'Make changes you may make yourself')
        case MCP_WORK_TAKE_SCOPE:
          return t('mcp.scope.workTake.title', 'Take work you give, report back')
        case MCP_PENTEST_DRAFT_SCOPE:
          return t(
            'mcp.scope.pentestDraft.title',
            'Save pentest findings as drafts, each confirmed by another campaign member'
          )
        default:
          return fallback || scope
      }
    },
    [t]
  )

  /** What a scope also allows, what it leaves out and what still asks first, a sentence each. */
  const scopeLimits = useCallback(
    (scope: string): string[] => {
      switch (scope) {
        case MCP_READ_SCOPE:
          return [t('mcp.scope.read.limitDesc', 'Not included: administration and secrets.')]
        case MCP_WORK_SCOPE:
          return [t('mcp.scope.work.hint', 'It can also take back your own requests.')]
        case MCP_FINDINGS_WORK_SCOPE:
          return [
            t(
              'mcp.scope.findingsWork.actsDesc',
              'Confirm, assign, change severity, create fix tasks, ask for a re-check.'
            ),
            t(
              'mcp.scope.findingsWork.asksDesc',
              'It asks you each time unless you allow otherwise.'
            ),
          ]
        case MCP_WRITE_SCOPE:
          return [
            t(
              'mcp.scope.write.limitDesc',
              "Not included: administration, approvals, secrets and starting your organization's AI."
            ),
            t(
              'mcp.scope.write.waitDesc',
              'Deleting, scanning, sending data out and changing many at once always ask first.'
            ),
          ]
        default:
          return []
      }
    },
    [t]
  )

  /** How an application identifies itself. */
  const clientKind = useCallback(
    (kind: ClientKind, host?: string): string => {
      switch (kind) {
        case 'metadata_document':
          return host
            ? t('mcp.client.publishedBy', 'Published by {host}', { host })
            : t('mcp.client.publishedByProvider', 'Published by its provider')
        case 'organization':
          return t('mcp.client.registeredByOrg', 'Registered by your organization')
        default:
          return t('mcp.client.selfRegistered', 'Unverified: registered itself')
      }
    },
    [t]
  )

  /** Why the organization refuses an application. */
  const blockedMessage = useCallback(
    (b: ConsentBlocked, kind: ClientKind, host?: string): string => {
      if (b === 'mcp_disabled') {
        return t(
          'mcp.consent.blocked.disabled',
          'Your organization has turned off AI assistants. An administrator can turn them on.'
        )
      }
      if (b === 'device_flow_disabled') {
        return t(
          'mcp.consent.blocked.deviceFlow',
          'Your organization does not allow signing a terminal in with a code. Connect from a computer with a browser instead, or ask an administrator.'
        )
      }
      if (kind === 'metadata_document' && host) {
        return t(
          'mcp.consent.blocked.publisher',
          'Applications published by {host} need an administrator’s approval before anyone can connect them.',
          { host }
        )
      }
      return t(
        'mcp.consent.blocked.unverified',
        'Nobody vouches for this application. An administrator can only allow it by allowing unverified applications for the whole organization.'
      )
    },
    [t]
  )

  /** What a scope allows on a connection that is allowed these scopes. */
  const scopeTitleAmong = useCallback(
    (scope: string, allowed: string[], fallback?: string): string =>
      scope === MCP_COMMENT_SCOPE && !runsCommentsAtOnce(allowed)
        ? t(
            'mcp.scope.comment.eachConfirmed',
            'Add comments to findings, each one confirmed by you in {product}'
          )
        : scopeTitle(scope, fallback),
    [t, scopeTitle]
  )

  return {
    scopeShort,
    scopePart,
    scopeTitle,
    scopeTitleAmong,
    scopeLimits,
    clientKind,
    blockedMessage,
  }
}
