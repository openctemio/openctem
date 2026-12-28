'use client'

/**
 * New repositories of a connection that accepts every project of its
 * self-managed GitLab (rules.all_repositories, api RFC-051). By default a
 * project seen for the first time is accepted automatically, bound to its
 * project id and listed here with a Block button; a connection that holds new
 * projects (rules.new_repositories hold) refuses it until an administrator
 * approves it or its top-level group. Approving a group trusts its name, and
 * every current and future project of it; blocking refuses at once and can be
 * undone. Decisions need a recent sign-in and are audited (the API enforces
 * both).
 */

import { useState } from 'react'
import { toast } from 'sonner'
import { ErrorState, GatedButton, RelativeTime } from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useDecideNewRepositories, useNewRepositories } from '../api/use-ci'
import type { CINewRepositoryDecision, CITrustConfig } from '../types'
import { EmptyState } from '@/features/shared/components/empty-state'

type Decision = NonNullable<CINewRepositoryDecision['decision']>
type Kind = 'project' | 'group'
/** `count`: jobs of a pending project refused so far (approving it shows the number). */
type Pending = { decision: Decision; kind: Kind; name: string; count?: number } | null

export function CINewRepositories({
  config,
  canWrite,
  onChanged,
  otherConnections = false,
  ask: asked,
}: {
  config: CITrustConfig
  canWrite: boolean
  /** The configuration's owners or repositories changed. */
  onChanged: () => void
  /** Another connection of this provider is on: a block here does not reach it. */
  otherConnections?: boolean
  /**
   * A decision a refusal's one-click fix asks for: its confirmation opens
   * at once (nothing is decided until it is confirmed).
   */
  ask?: { decision: Decision; kind: Kind; name: string }
}) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useNewRepositories(config.id ?? null)
  const { trigger, isMutating } = useDecideNewRepositories(config.id ?? null)
  const [confirm, setConfirm] = useState<Pending>(canWrite && asked ? asked : null)
  const noWrite = t(
    'scans.ci.noWrite',
    'Only owners and administrators can change CI trust and the gate'
  )

  const decide = async (p: NonNullable<Pending>) => {
    try {
      const next = await trigger({ decision: p.decision, items: [{ kind: p.kind, name: p.name }] })
      void mutate(next, { revalidate: false })
      onChanged()
      toast.success(
        p.decision === 'approve'
          ? t('scans.ci.newRepos.approved', '{name} approved', { name: p.name })
          : p.decision === 'block'
            ? t('scans.ci.newRepos.blocked', '{name} blocked', { name: p.name })
            : t('scans.ci.newRepos.unblocked', '{name} unblocked', { name: p.name })
      )
    } catch (e) {
      toast.error(getErrorMessage(e))
    }
  }
  /**
   * Every decision asks first: approving even one project lets its pipelines
   * run scans with this connection, so the full path and the number of jobs
   * refused so far are shown before it is confirmed.
   */
  const ask = (p: NonNullable<Pending>) => setConfirm(p)
  const approvingProject = confirm?.decision === 'approve' && confirm.kind === 'project'

  if (error)
    return (
      <ErrorState
        title={t('scans.ci.newRepos.title', 'New repositories')}
        error={error}
        onRetry={() => mutate()}
      />
    )
  if (isLoading || !data) return <Skeleton className="h-24 w-full" />

  const pending = data.pending ?? []
  const accepted = data.accepted ?? []
  const blocked = data.blocked ?? []
  const hold = data.new_repositories === 'hold'
  const approved = [...(data.approved_groups ?? []), ...(data.approved_projects ?? [])]

  return (
    <div className="space-y-4 text-sm" data-testid="ci-new-repos">
      <p className="text-muted-foreground">
        {hold
          ? t(
              'scans.ci.newRepos.description',
              'Jobs of a project seen for the first time are refused until you approve the project or its top-level group.'
            )
          : t(
              'scans.ci.newRepos.acceptedDescription',
              'Projects seen for the first time are accepted automatically, bound to their project id, and listed here. Block any you do not trust. To approve each new project first, turn on "Tighten: hold new projects until an administrator approves them" in the connection\'s rules.'
            )}
      </p>
      {data.list_full && (
        <p className="rounded-md border p-3" data-testid="ci-new-repos-full">
          {t(
            'scans.ci.newRepos.listFull',
            'The list is full: new projects are refused without being listed until you approve or block some of these.'
          )}
        </p>
      )}

      {pending.length === 0 && accepted.length === 0 ? (
        <EmptyState
          card={false}
          title={
            hold
              ? t('scans.ci.newRepos.none', 'No project is waiting for approval')
              : t('scans.ci.newRepos.noneSeen', 'No new project has sent a job yet')
          }
          data-testid="ci-new-repos-none"
        />
      ) : pending.length === 0 ? null : (
        <ul className="space-y-3" data-testid="ci-new-repos-groups">
          {pending.map((g) => (
            <li key={g.group} className="rounded-lg border" data-testid="ci-new-repos-group">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b p-3">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span className="min-w-0 break-words font-medium" title={g.group}>
                    <BreakText>{g.group}</BreakText>
                  </span>
                  {g.accepted_full && (
                    <span className="text-muted-foreground">
                      {t(
                        'scans.ci.newRepos.acceptedFull',
                        'Waits for you: as many projects as allowed were accepted automatically'
                      )}
                    </span>
                  )}
                  {g.full && (
                    <Badge variant="secondary">
                      {t('scans.ci.newRepos.groupFull', 'Full: newer projects not listed')}
                    </Badge>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <GatedButton
                    allowed={canWrite}
                    reason={noWrite}
                    size="sm"
                    variant="outline"
                    disabled={isMutating}
                    onClick={() => ask({ decision: 'approve', kind: 'group', name: g.group ?? '' })}
                  >
                    {t('scans.ci.newRepos.approveGroup', 'Approve group')}
                  </GatedButton>
                  <GatedButton
                    allowed={canWrite}
                    reason={noWrite}
                    size="sm"
                    variant="ghost"
                    disabled={isMutating}
                    onClick={() => ask({ decision: 'block', kind: 'group', name: g.group ?? '' })}
                  >
                    {t('scans.ci.newRepos.blockGroup', 'Block group')}
                  </GatedButton>
                </div>
              </div>
              <ul className="divide-y">
                {(g.projects ?? []).map((p) => (
                  <li
                    key={p.name}
                    className="flex flex-wrap items-center justify-between gap-2 p-3"
                    data-testid="ci-new-repos-project"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <p className="break-all font-mono" title={p.name}>
                        {p.name}
                      </p>
                      <p className="text-muted-foreground">
                        {t(
                          'scans.ci.newRepos.count',
                          '{count, plural, one {# job} other {# jobs}}',
                          {
                            count: p.count ?? 0,
                          }
                        )}
                        {', '}
                        {t('scans.ci.newRepos.lastSeen', 'last')}{' '}
                        <RelativeTime date={p.last_seen} />
                      </p>
                    </div>
                    <div className="flex gap-2">
                      <GatedButton
                        allowed={canWrite}
                        reason={noWrite}
                        size="sm"
                        variant="outline"
                        disabled={isMutating}
                        onClick={() =>
                          ask({
                            decision: 'approve',
                            kind: 'project',
                            name: p.name ?? '',
                            count: p.count ?? 0,
                          })
                        }
                      >
                        {t('scans.ci.newRepos.approve', 'Approve')}
                      </GatedButton>
                      <GatedButton
                        allowed={canWrite}
                        reason={noWrite}
                        size="sm"
                        variant="ghost"
                        disabled={isMutating}
                        onClick={() =>
                          ask({ decision: 'block', kind: 'project', name: p.name ?? '' })
                        }
                      >
                        {t('scans.ci.newRepos.block', 'Block')}
                      </GatedButton>
                    </div>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}

      {accepted.length > 0 && (
        <section className="space-y-2" data-testid="ci-new-repos-accepted">
          <h3 className="font-medium">
            {t('scans.ci.newRepos.acceptedTitle', 'Accepted automatically')}
          </h3>
          <ul className="divide-y rounded-lg border">
            {accepted.map((a) => (
              <li
                key={a.name}
                className="flex flex-wrap items-center justify-between gap-2 p-3"
                data-testid="ci-new-repos-accepted-project"
              >
                <div className="min-w-0 space-y-0.5">
                  <p className="min-w-0 break-words font-mono" title={a.name}>
                    <BreakText>{a.name ?? ''}</BreakText>
                  </p>
                  <p className="text-muted-foreground">
                    {t('scans.ci.newRepos.count', '{count, plural, one {# job} other {# jobs}}', {
                      count: a.count ?? 0,
                    })}
                    {', '}
                    {t('scans.ci.newRepos.lastSeen', 'last')} <RelativeTime date={a.last_seen} />
                  </p>
                </div>
                <GatedButton
                  allowed={canWrite}
                  reason={noWrite}
                  size="sm"
                  variant="ghost"
                  disabled={isMutating}
                  onClick={() => ask({ decision: 'block', kind: 'project', name: a.name ?? '' })}
                >
                  {t('scans.ci.newRepos.block', 'Block')}
                </GatedButton>
              </li>
            ))}
          </ul>
        </section>
      )}

      {blocked.length > 0 && (
        <section className="space-y-2" data-testid="ci-new-repos-blocked">
          <h3 className="font-medium">{t('scans.ci.newRepos.blockedTitle', 'Blocked')}</h3>
          <ul className="divide-y rounded-lg border">
            {blocked.map((b) => (
              <li
                key={`${b.kind}:${b.name}`}
                className="flex flex-wrap items-center justify-between gap-2 p-3"
              >
                <span className="min-w-0 break-words" title={b.name}>
                  <BreakText>
                    {b.kind === 'group'
                      ? t('scans.ci.newRepos.groupName', 'Group {name}', { name: b.name ?? '' })
                      : (b.name ?? '')}
                  </BreakText>
                  {b.seen_as && (
                    <span className="block text-muted-foreground">
                      <BreakText>
                        {t('scans.ci.newRepos.blockedSeenAs', 'Now {name}, still blocked', {
                          name: b.seen_as,
                        })}
                      </BreakText>
                    </span>
                  )}
                </span>
                <GatedButton
                  allowed={canWrite}
                  reason={noWrite}
                  size="sm"
                  variant="ghost"
                  disabled={isMutating}
                  onClick={() =>
                    ask({
                      decision: 'unblock',
                      kind: b.kind === 'group' ? 'group' : 'project',
                      name: b.name ?? '',
                    })
                  }
                >
                  {t('scans.ci.newRepos.unblock', 'Unblock')}
                </GatedButton>
              </li>
            ))}
          </ul>
        </section>
      )}

      {approved.length > 0 && (
        <p className="break-words text-muted-foreground" data-testid="ci-new-repos-approved">
          {t('scans.ci.newRepos.approvedList', 'Approved: {list}', { list: approved.join(', ') })}
        </p>
      )}

      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive={confirm?.decision === 'block'}
        title={
          approvingProject
            ? t('scans.ci.newRepos.approveProjectTitle', 'Approve this project?')
            : confirm?.decision === 'approve'
              ? t('scans.ci.newRepos.approveGroupTitle', 'Approve every project of {name}?', {
                  name: confirm?.name ?? '',
                })
              : confirm?.decision === 'block'
                ? t('scans.ci.newRepos.blockTitle', 'Block {name}?', { name: confirm?.name ?? '' })
                : t('scans.ci.newRepos.unblockTitle', 'Unblock {name}?', {
                    name: confirm?.name ?? '',
                  })
        }
        desc={
          approvingProject
            ? t(
                'scans.ci.newRepos.approveProjectDesc',
                'Its pipelines can run scans with this connection from now on, with no further step. You can block it later.'
              )
            : confirm?.decision === 'approve'
              ? t(
                  'scans.ci.newRepos.approveGroupDesc',
                  'Every current and future project of this group is accepted with no further step. GitLab tokens carry no group id: if the group is renamed or deleted and someone else takes its name, their projects are accepted too. Approve single projects when you do not control who owns the group.'
                )
              : confirm?.decision === 'block'
                ? t(
                    'scans.ci.newRepos.blockDesc',
                    'Its jobs are refused at once and it leaves your scope. You can unblock it later.'
                  )
                : hold
                  ? t(
                      'scans.ci.newRepos.unblockDesc',
                      'Its jobs wait for approval again; nothing is approved by unblocking.'
                    )
                  : t(
                      'scans.ci.newRepos.unblockAcceptDesc',
                      'Its next job is accepted automatically again, as a new project.'
                    )
        }
        preview={
          confirm
            ? {
                summary: (
                  <span className="block space-y-1">
                    <span
                      className="block break-all font-mono"
                      data-testid="ci-new-repos-confirm-name"
                    >
                      {confirm.name}
                    </span>
                    {approvingProject && (
                      <span className="block font-normal text-muted-foreground">
                        {t(
                          'scans.ci.newRepos.refusedSoFar',
                          '{count, plural, one {# job was refused} other {# jobs were refused}} so far',
                          {
                            count:
                              confirm.count ??
                              pending
                                .flatMap((g) => g.projects ?? [])
                                .find((p) => p.name === confirm.name)?.count ??
                              0,
                          }
                        )}
                      </span>
                    )}
                    {confirm.decision === 'block' && otherConnections && (
                      <span className="block font-normal text-muted-foreground">
                        {t(
                          'scans.ci.newRepos.blockOnlyHere',
                          'This blocks it in this connection only. Another connection that accepts it still lets it in.'
                        )}
                      </span>
                    )}
                  </span>
                ),
              }
            : undefined
        }
        confirmText={
          approvingProject
            ? t('scans.ci.newRepos.approve', 'Approve')
            : confirm?.decision === 'approve'
              ? t('scans.ci.newRepos.approveGroup', 'Approve group')
              : confirm?.decision === 'block'
                ? t('scans.ci.newRepos.block', 'Block')
                : t('scans.ci.newRepos.unblock', 'Unblock')
        }
        handleConfirm={() => {
          const p = confirm
          setConfirm(null)
          if (p) void decide(p)
        }}
      />
    </div>
  )
}
