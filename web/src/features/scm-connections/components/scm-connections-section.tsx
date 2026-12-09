'use client'

import { HealthStatus } from '@/components/ui/health-status'
import { useState } from 'react'
import { Plus, Link2, AlertCircle, RefreshCw, Loader2, ChevronRight } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { Badge } from '@/components/ui/badge'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Skeleton } from '@/components/ui/skeleton'
import { CARD_GRID, EmptyState } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'

import { AddConnectionDialog } from './add-connection-dialog'
import { SCMConnectionCard } from './scm-connection-card'
import { useSCMIntegrationsApi, invalidateSCMIntegrationsCache } from '@/features/integrations'

interface SCMConnectionsSectionProps {
  onConnectionSelect?: (connectionId: string | null) => void
  selectedConnectionId?: string | null
}

export function SCMConnectionsSection({
  onConnectionSelect,
  selectedConnectionId,
}: SCMConnectionsSectionProps) {
  const { t } = useTranslation()
  const [isOpen, setIsOpen] = useState(false) // Collapsed by default
  const [addDialogOpen, setAddDialogOpen] = useState(false)

  const { data: connectionsData, error, isLoading, mutate } = useSCMIntegrationsApi()

  // Handle the API response format
  const connections = connectionsData?.data ?? []

  const handleRefresh = async () => {
    await invalidateSCMIntegrationsCache()
    await mutate()
  }

  const connectedCount = connections.filter((c) => c.status === 'connected').length
  const errorCount = connections.filter((c) => c.status === 'error').length

  if (error) {
    return (
      <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-4">
        <div className="flex items-center gap-2 text-destructive">
          <AlertCircle className="h-4 w-4" />
          <span className="text-sm font-medium">
            {t('scmConnections.section.loadFailed', 'Failed to load source control connections')}
          </span>
        </div>
        <p className="text-sm text-muted-foreground mt-1">
          {error.message ||
            t('scmConnections.section.unexpectedError', 'An unexpected error occurred')}
        </p>
        <Button variant="outline" size="sm" className="mt-2" onClick={handleRefresh}>
          <RefreshCw className="h-4 w-4" />
          {t('common.retry', 'Retry')}
        </Button>
      </div>
    )
  }

  return (
    <>
      <Collapsible open={isOpen} onOpenChange={setIsOpen}>
        <div className="flex items-center justify-between mb-3">
          <CollapsibleTrigger asChild>
            <Button variant="ghost" className="gap-2 -ms-2">
              <ChevronRight
                className={`h-4 w-4 transition-transform duration-200 ${isOpen ? 'rotate-90' : ''}`}
              />
              <Link2 className="h-4 w-4" />
              <span className="font-medium">
                {t('scmIntegration.page.title', 'Source control connections')}
              </span>
              {!isLoading && connections && (
                <div className="flex items-center gap-1.5">
                  <Badge variant="secondary" className="h-5 px-1.5 text-xs">
                    {connections.length}
                  </Badge>
                  {connectedCount > 0 && (
                    <HealthStatus
                      state="ok"
                      label={t('scmConnections.section.active', '{count} active', {
                        count: connectedCount,
                      })}
                    />
                  )}
                  {errorCount > 0 && (
                    <HealthStatus
                      state="down"
                      label={t('scmConnections.section.errorCount', '{count} error', {
                        count: errorCount,
                      })}
                    />
                  )}
                </div>
              )}
            </Button>
          </CollapsibleTrigger>
          <div className="flex items-center gap-2">
            <IconButton
              label={t('common.refresh', 'Refresh')}
              variant="ghost"
              size="icon-sm"
              onClick={handleRefresh}
              disabled={isLoading}
            >
              {isLoading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="h-4 w-4" />
              )}
            </IconButton>
            <Button size="sm" onClick={() => setAddDialogOpen(true)}>
              <Plus className="h-4 w-4" />
              {t('scmIntegration.page.addConnection', 'Add connection')}
            </Button>
          </div>
        </div>

        <CollapsibleContent>
          {isLoading ? (
            <div className={`${CARD_GRID} gap-3`}>
              {[...Array(3)].map((_, i) => (
                <div key={i} className="rounded-lg border p-4">
                  <div className="flex items-center gap-3 mb-3">
                    <Skeleton className="h-10 w-10 rounded-lg" />
                    <div className="space-y-1.5 flex-1">
                      <Skeleton className="h-4 w-24" />
                      <Skeleton className="h-3 w-32" />
                    </div>
                  </div>
                  <div className="flex items-center justify-between">
                    <Skeleton className="h-5 w-20" />
                    <Skeleton className="h-4 w-16" />
                  </div>
                </div>
              ))}
            </div>
          ) : connections && connections.length > 0 ? (
            <div className={`${CARD_GRID} gap-3`}>
              {connections.map((connection) => (
                <SCMConnectionCard
                  key={connection.id}
                  connection={connection}
                  repositoryCount={connection.scm_extension?.repository_count || 0}
                  selected={selectedConnectionId === connection.id}
                  onSelect={() =>
                    onConnectionSelect?.(
                      selectedConnectionId === connection.id ? null : connection.id
                    )
                  }
                />
              ))}
            </div>
          ) : (
            <EmptyState
              card={false}
              icon={Link2}
              title={t('scmIntegration.page.emptyTitle', 'No source control connections')}
              description={t(
                'scmConnections.section.emptyDescription',
                'Connect your GitHub, GitLab, or Bitbucket account to import repositories'
              )}
            />
          )}
        </CollapsibleContent>
      </Collapsible>

      <AddConnectionDialog
        open={addDialogOpen}
        onOpenChange={setAddDialogOpen}
        onSuccess={handleRefresh}
      />
    </>
  )
}
