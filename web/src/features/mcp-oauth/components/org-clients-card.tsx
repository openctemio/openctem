'use client'

import { useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { getErrorMessage } from '@/lib/api/error-handler'

import { deleteOrgClient, type McpOrgClient, useOrgClients } from '../api/connections'
import { RegisterClientDialog } from './register-client-dialog'
import { confirmName } from '@/lib/confirm-name'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState, ErrorState } from '@/features/shared'

interface OrgClientsCardProps {
  canEdit: boolean
  /** Shows the steps of connecting what was just registered. */
  onContinue: () => void
}

/**
 * Applications the organization registers in advance (RFC-062 §5): members
 * see them as "registered by your organization", and no other organization
 * can use them. The client id is not a secret; the application proves itself
 * with PKCE and may only return to the exact redirect URIs listed here.
 */
export function OrgClientsCard({ canEdit, onContinue }: OrgClientsCardProps) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useOrgClients(true)
  const [open, setOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [pendingDelete, setPendingDelete] = useState<McpOrgClient | null>(null)

  const remove = async () => {
    if (!pendingDelete) return
    setSaving(true)
    try {
      await deleteOrgClient(pendingDelete.id)
      toast.success(
        t('mcp.orgClients.deleted', '{name} deleted; its connections ended', {
          name: pendingDelete.name,
        })
      )
      setPendingDelete(null)
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('mcp.orgClients.deleteFailed', 'Could not delete the application'))
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
        <div className="space-y-1.5">
          <CardTitle>{t('mcp.orgClients.title', 'Registered by your organization')}</CardTitle>
          <CardDescription>
            {t(
              'mcp.orgClients.description',
              'For an AI application your organization runs or vouches for. Give it the client id; it can only return to the addresses listed here.'
            )}
          </CardDescription>
        </div>
        {canEdit && (
          <Button size="sm" onClick={() => setOpen(true)}>
            <Plus className="h-4 w-4" aria-hidden />
            {t('mcp.orgClients.register', 'Register')}
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {isLoading ? (
          <Skeleton className="h-16 w-full" />
        ) : error && !data ? (
          <ErrorState
            title={t('mcp.orgClients.errorTitle', 'the registered applications')}
            error={error}
            onRetry={() => void mutate()}
          />
        ) : !data || data.data.length === 0 ? (
          <EmptyState title={t('mcp.orgClients.none', 'None registered.')} />
        ) : (
          <ul className="divide-y rounded-md border">
            {data.data.map((c) => (
              <li
                key={c.id}
                className="flex flex-col gap-2 p-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <p className="font-medium break-words">{c.name}</p>
                  <p className="no-scrollbar overflow-x-auto font-mono text-xs whitespace-nowrap">
                    {c.client_id}
                  </p>
                  <p className="text-muted-foreground text-xs break-words">
                    {c.redirect_uris.join(', ')}
                  </p>
                </div>
                {canEdit && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setPendingDelete(c)}
                    className="shrink-0"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden />
                    {t('mcp.orgClients.delete', 'Delete')}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>

      {canEdit && (
        <RegisterClientDialog open={open} onOpenChange={setOpen} onContinue={onContinue} />
      )}

      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(v) => !v && !saving && setPendingDelete(null)}
        destructive
        title={t('mcp.orgClients.deleteTitle', 'Delete the application {name}?', {
          name: pendingDelete?.name ?? '',
        })}
        desc={t(
          'mcp.orgClients.deleteDesc',
          'Every connection made with it ends at once and it can no longer be authorized. This cannot be undone.'
        )}
        confirmText={t('mcp.orgClients.deleteConfirm', 'Delete application')}
        isLoading={saving}
        typeToConfirm={
          pendingDelete ? confirmName(pendingDelete.name, pendingDelete.id) : undefined
        }
        handleConfirm={() => remove()}
      />
    </Card>
  )
}
