'use client'

import { useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { ArrowLeftRight, ChevronRight, Plus, TriangleAlert, FlaskConical } from 'lucide-react'
import { Main } from '@/components/layout'
import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import {
  EmptyState,
  ErrorState,
  NameOrUntitled,
  PageHeader,
  RelativeTime,
  PageStack,
} from '@/features/shared'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'
import { useMappingProfiles } from '../api/use-ticket-mapping-api'
import { CreateMappingDialog, type MappingPreset } from './create-mapping-dialog'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,31}$/i
const ISSUE_TYPE_ID = /^\d{1,20}$/

/** A destination named in the URL (?new=1&integration=&kind=&project=&type=),
 *  from the integration's issue types; every value is checked. */
export function presetFromParams(p: URLSearchParams | null): MappingPreset | undefined {
  if (!p || p.get('new') !== '1') return undefined
  const integrationId = p.get('integration') ?? ''
  const kind = p.get('kind')
  const projectKey = p.get('project') ?? ''
  const issueTypeId = p.get('type') ?? ''
  if (
    !UUID.test(integrationId) ||
    (kind !== 'finding' && kind !== 'task') ||
    !PROJECT_KEY.test(projectKey) ||
    !ISSUE_TYPE_ID.test(issueTypeId)
  ) {
    return undefined
  }
  return { integrationId, kind, projectKey: projectKey.toUpperCase(), issueTypeId }
}

/** Settings → Integrations → Ticket field mapping: every destination's
 *  mapping profile, its published version, draft, dry run and drift. */
export function MappingListView() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const params = useSearchParams()
  // Only a person who may create mappings gets the dialog from a link.
  const preset = can(Permission.IntegrationsManage) ? presetFromParams(params) : undefined
  const [createOpen, setCreateOpen] = useState(Boolean(preset))
  const { data, error, isLoading, mutate } = useMappingProfiles()
  const profiles = data?.data ?? []

  // The state in plain words: never published, published, or published
  // with unpublished changes (Publish is in the editor).
  const statusText = (p: (typeof profiles)[number]) => {
    if (p.published_version === 0) {
      return t('ticketMapping.list.draftOnly', 'Draft, not published')
    }
    if (p.draft_version > 0) {
      return t('ticketMapping.list.publishedWithDraft', 'Published v{v}, changes not published', {
        v: p.published_version,
      })
    }
    return t('ticketMapping.list.published', 'Published v{v}', { v: p.published_version })
  }

  const newButton = (
    <Can permission={Permission.IntegrationsManage}>
      <Button onClick={() => setCreateOpen(true)}>
        <Plus className="h-4 w-4" aria-hidden />
        {t('ticketMapping.list.new', 'New mapping')}
      </Button>
    </Can>
  )

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('ticketMapping.list.title', 'Ticket field mapping')}
          description={t(
            'ticketMapping.list.description',
            'Which {product} attribute goes to which Jira field, which Jira field comes back, and how statuses map, per project and issue type.'
          )}
        >
          {/* The create button stays in the header; the empty state only explains. */}
          {newButton}
        </PageHeader>

        <div>
          {isLoading ? (
            <div className="grid gap-3">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-20 w-full" />
              ))}
            </div>
          ) : error ? (
            <ErrorState
              title={t('ticketMapping.list.title', 'Ticket field mapping')}
              error={error}
              onRetry={() => mutate()}
            />
          ) : profiles.length === 0 ? (
            <EmptyState
              icon={ArrowLeftRight}
              title={t('ticketMapping.list.emptyTitle', 'No field mapping yet')}
              description={t(
                'ticketMapping.list.emptyDescription',
                'Without a mapping, tickets use the built-in fields: summary, description, priority from severity and labels.'
              )}
            />
          ) : (
            <div className="grid gap-3">
              {profiles.map((p) => (
                // The whole card opens the editor (one link, nothing
                // interactive inside), the same pattern as LinkCard.
                <Link
                  key={p.id}
                  href={`/settings/integrations/ticketing/mappings/${p.id}`}
                  className="group rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <Card className="py-0 transition-colors group-hover:border-primary/50">
                    <CardContent className="flex items-center gap-3 p-4">
                      <div className="min-w-0 flex-1">
                        <span className="font-medium group-hover:underline">
                          <NameOrUntitled
                            name={p.name}
                            fallback={t('ticketMapping.list.untitled', 'Untitled mapping')}
                          />
                        </span>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <span>
                            {t('ticketMapping.list.project', 'Project {key}', {
                              key: p.project_key,
                            })}
                          </span>
                          <span>
                            {t('ticketMapping.list.issueType', 'Type {type}', {
                              type: p.issue_type || p.issue_type_id,
                            })}
                          </span>
                          <Badge variant="secondary">
                            {p.object_kind === 'task'
                              ? t('ticketMapping.kind.taskShort', 'Tasks')
                              : t('ticketMapping.kind.findingShort', 'Findings')}
                          </Badge>
                          <span>
                            {t('ticketMapping.list.updated', 'Updated')}{' '}
                            <RelativeTime date={p.updated_at} past />
                          </span>
                        </div>
                        <div className="mt-2 flex flex-wrap items-center gap-2">
                          <Badge variant="outline">{statusText(p)}</Badge>
                          {p.dry_run && (
                            <Badge
                              variant="secondary"
                              title={t(
                                'ticketMapping.list.dryRunHint',
                                'Tickets use the built-in fields, this mapping is only logged'
                              )}
                            >
                              <FlaskConical className="me-1 h-3 w-3" aria-hidden />
                              {t('ticketMapping.list.dryRun', 'Dry run')}
                            </Badge>
                          )}
                          {p.drifted && (
                            <Badge variant="destructive">
                              <TriangleAlert className="me-1 h-3 w-3" aria-hidden />
                              {t('ticketMapping.list.drifted', 'Jira changed')}
                            </Badge>
                          )}
                        </div>
                      </div>
                      <span className="flex shrink-0 items-center gap-1 text-sm font-medium text-primary">
                        <span>
                          {can(Permission.IntegrationsManage)
                            ? t('ticketMapping.list.edit', 'Edit')
                            : t('ticketMapping.list.open', 'Open')}
                        </span>
                        <ChevronRight className="h-4 w-4" aria-hidden />
                      </span>
                    </CardContent>
                  </Card>
                </Link>
              ))}
            </div>
          )}
        </div>
        <CreateMappingDialog open={createOpen} onOpenChange={setCreateOpen} initial={preset} />
      </PageStack>
    </Main>
  )
}
