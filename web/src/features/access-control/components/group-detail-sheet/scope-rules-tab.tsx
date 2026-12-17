'use client'

import { useState, useCallback, useRef } from 'react'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Plus,
  Pencil,
  Trash2,
  Eye,
  RefreshCw,
  Loader2,
  Tag,
  Layers,
  Zap,
  AlertCircle,
} from 'lucide-react'
import { DataTableRowActions, EmptyState } from '@/features/shared'
import { toast } from 'sonner'
import {
  useScopeRules,
  useCreateScopeRule,
  useUpdateScopeRule,
  useDeleteScopeRule,
  useReconcileGroup,
} from '@/features/access-control/api/use-scope-rules'
import { fetcherWithOptions } from '@/lib/api/client'
import type { PreviewScopeRuleResult } from '@/features/access-control/types'
import {
  SCOPE_RULE_TYPE_LABELS,
  OWNERSHIP_TYPE_LABELS,
} from '@/features/access-control/types/scope-rule.types'
import type {
  ScopeRule,
  CreateScopeRuleInput,
  UpdateScopeRuleInput,
} from '@/features/access-control/types'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Can } from '@/lib/permissions'
import { useGroupChannel } from '@/hooks/use-websocket'
import type { ScopeChangeEventData } from '@/lib/websocket/types'
import { ScopeRuleDialog } from './scope-rule-dialog'
import { confirmName } from '@/lib/confirm-name'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { ListSearch } from '@/features/shared/components/list-search'

interface ScopeRulesTabProps {
  groupId: string | null
}

export function ScopeRulesTab({ groupId }: ScopeRulesTabProps) {
  const { t } = useTranslation()
  const { scopeRules, isLoading, isError, error, mutate } = useScopeRules(groupId)
  const { createScopeRule, isCreating } = useCreateScopeRule(groupId)
  const { reconcileGroup, isReconciling } = useReconcileGroup(groupId)

  // Subscribe to real-time scope rule changes via WebSocket
  const lastToastRef = useRef(0)
  useGroupChannel<ScopeChangeEventData>(groupId, {
    enabled: !!groupId,
    onData: (event) => {
      // Auto-refresh the scope rules list
      mutate()
      // Show toast for significant changes (debounced to avoid spam)
      const now = Date.now()
      if (
        (event.assets_added > 0 || event.assets_removed > 0) &&
        now - lastToastRef.current > 5000
      ) {
        lastToastRef.current = now
        const parts: string[] = []
        if (event.assets_added > 0)
          parts.push(t('org.scopeRules.liveAdded', '{count} added', { count: event.assets_added }))
        if (event.assets_removed > 0)
          parts.push(
            t('org.scopeRules.liveRemoved', '{count} removed', { count: event.assets_removed })
          )
        toast.info(
          t('org.scopeRules.liveUpdated', 'Scope updated: {changes}', { changes: parts.join(', ') })
        )
      }
    },
  })

  const [searchQuery, setSearchQuery] = useState('')
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<ScopeRule | null>(null)
  const [deleteConfirm, setDeleteConfirm] = useState<ScopeRule | null>(null)
  const [confirmReconcile, setConfirmReconcile] = useState(false)
  const [previewingRule, setPreviewingRule] = useState<ScopeRule | null>(null)

  // Mutation hooks - always called with stable IDs (null-safe via SWR)
  const { updateScopeRule, isUpdating } = useUpdateScopeRule(groupId, editingRule?.id || null)
  const { deleteScopeRule, isDeleting } = useDeleteScopeRule(groupId, deleteConfirm?.id || null)

  const [isPreviewing, setIsPreviewing] = useState(false)
  const [previewResult, setPreviewResult] = useState<{
    matching_assets: number
    already_assigned: number
    would_add: number
  } | null>(null)

  const filteredRules = scopeRules.filter(
    (rule) =>
      rule.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      rule.rule_type.toLowerCase().includes(searchQuery.toLowerCase())
  )

  const handleCreate = useCallback(
    async (data: CreateScopeRuleInput | UpdateScopeRuleInput) => {
      if (!groupId) return
      try {
        await createScopeRule(data as CreateScopeRuleInput)
        toast.success(t('org.scopeRules.created', 'Scope rule created'))
        setDialogOpen(false)
        mutate()
      } catch (error) {
        toast.error(
          getErrorMessage(error, t('org.scopeRules.createFailed', 'Failed to create scope rule'))
        )
      }
    },
    [groupId, createScopeRule, mutate, t]
  )

  const handleUpdate = useCallback(
    async (data: CreateScopeRuleInput | UpdateScopeRuleInput) => {
      try {
        await updateScopeRule(data as UpdateScopeRuleInput)
        toast.success(t('org.scopeRules.updated', 'Scope rule updated'))
        setEditingRule(null)
        mutate()
      } catch (error) {
        toast.error(
          getErrorMessage(error, t('org.scopeRules.updateFailed', 'Failed to update scope rule'))
        )
      }
    },
    [updateScopeRule, mutate, t]
  )

  const handleDelete = useCallback(async () => {
    if (!deleteConfirm) return
    try {
      await deleteScopeRule()
      toast.success(t('org.scopeRules.deleted', 'Scope rule deleted'))
      setDeleteConfirm(null)
      mutate()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('org.scopeRules.deleteFailed', 'Failed to delete scope rule'))
      )
    }
  }, [deleteConfirm, deleteScopeRule, mutate, t])

  const handlePreview = useCallback(
    async (rule: ScopeRule) => {
      if (!groupId) return
      setPreviewingRule(rule)
      setPreviewResult(null)
      setIsPreviewing(true)
      try {
        const result = await fetcherWithOptions<PreviewScopeRuleResult>(
          `/api/v1/groups/${groupId}/scope-rules/${rule.id}/preview`,
          { method: 'POST' }
        )
        setPreviewResult(result)
      } catch (error) {
        toast.error(getErrorMessage(error, 'Failed to preview scope rule'))
        setPreviewingRule(null)
      } finally {
        setIsPreviewing(false)
      }
    },
    [groupId]
  )

  const handleReconcile = useCallback(async () => {
    try {
      setConfirmReconcile(false)
      const result = await reconcileGroup()
      const r = result as { rules_evaluated: number; assets_added: number; assets_removed: number }
      toast.success(
        t(
          'org.scopeRules.reconciled',
          'Reconciled: {rules} rules evaluated, {added} assets added, {removed} removed',
          { rules: r.rules_evaluated, added: r.assets_added, removed: r.assets_removed }
        )
      )
      mutate()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('org.scopeRules.reconcileFailed', 'Failed to reconcile'))
      )
    }
  }, [reconcileGroup, mutate, t])

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <h4 className="text-sm font-medium">
          {t('org.scopeRules.title', 'Scope rules ({count})', { count: scopeRules.length })}
        </h4>
        <div className="flex items-center gap-2">
          <Can route="POST /api/v1/groups/{groupId}/scope-rules/reconcile" mode="disable">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setConfirmReconcile(true)}
              disabled={isReconciling || scopeRules.length === 0}
            >
              {isReconciling ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="h-4 w-4" />
              )}
              {t('org.scopeRules.reconcile', 'Reconcile')}
            </Button>
          </Can>
          <Can route="POST /api/v1/groups/{groupId}/scope-rules" mode="disable">
            <Button size="sm" onClick={() => setDialogOpen(true)} disabled={isCreating || !groupId}>
              <Plus className="h-4 w-4" />
              {t('org.scopeRules.add', 'Add rule')}
            </Button>
          </Can>
        </div>
      </div>

      {scopeRules.length > 3 && (
        <ListSearch
          className="mb-4"
          value={searchQuery}
          onChange={setSearchQuery}
          placeholder={t('org.scopeRules.search', 'Search rules…')}
        />
      )}

      {isLoading ? (
        <div className="space-y-3">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-16 w-full" />
          ))}
        </div>
      ) : isError ? (
        <div className="text-center py-8 text-muted-foreground">
          <AlertCircle className="h-8 w-8 mx-auto mb-2 text-destructive opacity-70" />
          <p className="text-sm text-destructive">
            {t('org.scopeRules.loadFailed', 'Failed to load scope rules')}
          </p>
          <p className="text-xs mt-1">
            {error?.message || t('org.scopeRules.unexpectedError', 'An unexpected error occurred')}
          </p>
          <Button variant="outline" size="sm" className="mt-3" onClick={() => mutate()}>
            {t('org.scopeRules.tryAgain', 'Try again')}
          </Button>
        </div>
      ) : scopeRules.length === 0 ? (
        <EmptyState
          icon={Zap}
          title={t('org.scopeRules.emptyTitle', 'No scope rules configured')}
          description={t(
            'org.scopeRules.emptyDescription',
            'Add rules to automatically assign assets based on tags or asset group membership.'
          )}
          card={false}
        />
      ) : filteredRules.length === 0 ? (
        <div className="text-center py-8 text-muted-foreground">
          <p>
            {t('org.scopeRules.noMatch', 'No rules found matching "{query}"', {
              query: searchQuery,
            })}
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {filteredRules.map((rule) => (
            <div
              key={rule.id}
              className="flex items-center justify-between p-3 rounded-lg border hover:bg-muted/50 transition-colors"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="p-2 rounded-lg bg-muted">
                  {rule.rule_type === 'tag_match' ? (
                    <Tag className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <Layers className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <p className="font-medium text-sm truncate">{rule.name}</p>
                    {!rule.is_active && (
                      <Badge variant="secondary" className="text-[10px]">
                        {t('org.scopeRules.inactive', 'Inactive')}
                      </Badge>
                    )}
                  </div>
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <span>{SCOPE_RULE_TYPE_LABELS[rule.rule_type] || rule.rule_type}</span>
                    <span>-</span>
                    <span>{OWNERSHIP_TYPE_LABELS[rule.ownership_type] || rule.ownership_type}</span>
                    {rule.rule_type === 'tag_match' && rule.match_tags?.length > 0 && (
                      <>
                        <span>-</span>
                        <span className="truncate">
                          {rule.match_tags.slice(0, 3).join(', ')}
                          {rule.match_tags.length > 3 && ` +${rule.match_tags.length - 3}`}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-shrink-0">
                <DataTableRowActions
                  title={rule.name}
                  label={t('org.scopeRules.actionsFor', 'Actions for {name}', { name: rule.name })}
                  actions={[
                    {
                      label: t('org.scopeRules.preview', 'Preview'),
                      icon: Eye,
                      onClick: () => handlePreview(rule),
                    },
                    {
                      label: t('org.scopeRules.edit', 'Edit'),
                      icon: Pencil,
                      route: 'PUT /api/v1/groups/{groupId}/scope-rules/{ruleId}',
                      onClick: () => setEditingRule(rule),
                    },
                    {
                      label: t('org.scopeRules.delete', 'Delete'),
                      icon: Trash2,
                      destructive: true,
                      route: 'DELETE /api/v1/groups/{groupId}/scope-rules/{ruleId}',
                      onClick: () => setDeleteConfirm(rule),
                    },
                  ]}
                />
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create Dialog */}
      <ScopeRuleDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        groupId={groupId}
        isSubmitting={isCreating}
        onSubmit={handleCreate}
      />

      {/* Edit Dialog */}
      <ScopeRuleDialog
        open={!!editingRule}
        onOpenChange={(open) => !open && setEditingRule(null)}
        rule={editingRule}
        isSubmitting={isUpdating}
        onSubmit={handleUpdate}
      />

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={!!deleteConfirm}
        onOpenChange={(open) => !open && setDeleteConfirm(null)}
        destructive
        title={t('confirm.scopeRule.deleteTitle', 'Delete the scope rule "{name}"?', {
          name: deleteConfirm?.name ?? '',
        })}
        desc={t(
          'confirm.scopeRule.deleteDesc',
          'Assets this rule assigned to the team automatically are removed from it, and the team loses access to them unless another grant covers them. This cannot be undone.'
        )}
        confirmText={
          isDeleting
            ? t('confirm.deleting', 'Deleting…')
            : t('confirm.scopeRule.deleteButton', 'Delete scope rule')
        }
        isLoading={isDeleting}
        typeToConfirm={
          deleteConfirm ? confirmName(deleteConfirm.name, deleteConfirm.id) : undefined
        }
        handleConfirm={handleDelete}
      />

      <ConfirmDialog
        open={confirmReconcile}
        onOpenChange={setConfirmReconcile}
        title={t('confirm.scopeRule.reconcileTitle', 'Reconcile the scope rules of this team?')}
        desc={t(
          'confirm.scopeRule.reconcileDesc',
          'Every rule runs now. Assets that match are added to the team, and assets that no longer match are removed from it, with their access.'
        )}
        confirmText={t('confirm.scopeRule.reconcileButton', 'Reconcile now')}
        handleConfirm={handleReconcile}
      />

      {/* Preview Dialog */}
      <Dialog
        open={!!previewingRule}
        onOpenChange={(open) => {
          if (!open) {
            setPreviewingRule(null)
            setPreviewResult(null)
          }
        }}
      >
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle>
              {t('org.scopeRules.previewTitle', 'Preview: {name}', {
                name: previewingRule?.name ?? '',
              })}
            </DialogTitle>
            <DialogDescription>
              {t(
                'org.scopeRules.previewDescription',
                'Shows how many assets would be affected by this scope rule.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="py-4">
              {isPreviewing || !previewResult ? (
                <div className="flex items-center justify-center py-8" aria-busy="true">
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
              ) : (
                <div className="grid grid-cols-3 gap-4 text-center">
                  <div className="p-3 rounded-lg bg-muted">
                    <p className="text-figure tabular-nums">{previewResult.matching_assets}</p>
                    <p className="text-xs text-muted-foreground">
                      {t('org.scopeRules.previewMatching', 'Matching assets')}
                    </p>
                  </div>
                  <div className="p-3 rounded-lg bg-muted">
                    <p className="text-figure tabular-nums">{previewResult.already_assigned}</p>
                    <p className="text-xs text-muted-foreground">
                      {t('org.scopeRules.previewAssigned', 'Already assigned')}
                    </p>
                  </div>
                  <div className="p-3 rounded-lg bg-success/10">
                    <p className="text-figure tabular-nums text-success">
                      {previewResult.would_add}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t('org.scopeRules.previewWouldAdd', 'Would add')}
                    </p>
                  </div>
                </div>
              )}
            </div>
          </DialogBody>
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setPreviewingRule(null)
                setPreviewResult(null)
              }}
            >
              {t('common.close', 'Close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
