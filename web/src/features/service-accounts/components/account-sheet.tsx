'use client'

import { useState } from 'react'
import { Bot, KeyRound, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import Link from '@/components/link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import {
  GenerateKeyDialog,
  RevealKeyDialog,
} from '@/features/api-keys/components/generate-key-dialog'
import { DataTableRowActions } from '@/features/shared/components/data-table-row-actions'
import { EmptyState } from '@/features/shared/components/empty-state'
import { ErrorState } from '@/features/shared/components/error-state'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDate } from '@/lib/app-locale'
import { Permission, useCanMutate, usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  useCreateServiceAccountKey,
  useDeleteServiceAccountKey,
  useServiceAccountKeys,
  type ServiceAccount,
} from '../api/use-service-accounts'
import { AccountAccess } from './account-access'

/** One service account: what it may see and do (Access), then its API keys. */
export function AccountSheet({
  account,
  accessFailed,
  onRetryAccess,
  onClose,
}: {
  account: ServiceAccount
  accessFailed: boolean
  onRetryAccess: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  // Listing an account's keys is for owners and administrators who can read
  // members and API keys (the API's gate on GET .../api-keys).
  const { isAdmin, can } = usePermissions()
  const seesKeys = isAdmin() && can(Permission.MembersRead) && can(Permission.ApiKeysRead)
  const person = account.owner_name
    ? toDisplayText(account.owner_name, 120)
    : t('settings.serviceAccounts.unassigned', 'Unassigned')
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{toDisplayText(account.name, 120)}</SheetTitle>
          <SheetDescription>
            {t(
              'settings.serviceAccounts.sheetDescription',
              'Service account, accountable: {person}',
              { person }
            )}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="space-y-6">
          {account.ai_agent && (
            <Alert>
              <Bot aria-hidden />
              <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                {t(
                  'settings.serviceAccounts.aiAccount',
                  'This is the account of an AI. Its keys and roles are not changed here.'
                )}
                <Button variant="outline" asChild>
                  <Link href="/settings/ai#ai-agents">
                    {t('settings.serviceAccounts.openAiSettings', 'Open AI settings')}
                  </Link>
                </Button>
              </AlertDescription>
            </Alert>
          )}
          <AccountAccess account={account} failed={accessFailed} onRetry={onRetryAccess} />
          {seesKeys && <AccountKeys account={account} />}
        </SheetBody>
      </SheetContent>
    </Sheet>
  )
}

function AccountKeys({ account }: { account: ServiceAccount }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useServiceAccountKeys(account.id)
  const { trigger: createKey, isMutating: creating } = useCreateServiceAccountKey(account.id)
  const { trigger: deleteKey, isMutating: deleting } = useDeleteServiceAccountKey(account.id)
  const canMint = useCanMutate('POST /api/v1/service-accounts/{id}/api-keys') && !account.ai_agent
  const [genOpen, setGenOpen] = useState(false)
  const [newKey, setNewKey] = useState('')
  const [pendingDelete, setPendingDelete] = useState<{ id: string; name: string } | null>(null)
  const keys = data?.data ?? []
  const accountName = toDisplayText(account.name, 120)

  async function handleDelete() {
    if (!pendingDelete) return
    try {
      await deleteKey(pendingDelete.id)
      toast.success(t('settings.apiKeys.deleted', 'Key deleted'))
      setPendingDelete(null)
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('settings.apiKeys.deleteFailed', 'Could not delete the key'))
      )
    }
  }

  return (
    <section className="space-y-3" aria-labelledby="sa-keys">
      <div className="flex min-h-8 items-center justify-between gap-2">
        <h3 id="sa-keys" className="text-body font-semibold">
          {t('settings.apiKeys.title', 'API keys')}
        </h3>
        {canMint && (
          <Button variant="outline" onClick={() => setGenOpen(true)}>
            <Plus aria-hidden />
            {t('settings.serviceAccounts.generateKey', 'Generate key')}
          </Button>
        )}
      </div>
      {isLoading ? (
        <Skeleton className="h-24 rounded-lg" />
      ) : error ? (
        <ErrorState
          title={t('settings.apiKeys.title', 'API keys')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : keys.length === 0 ? (
        <EmptyState icon={KeyRound} title={t('settings.serviceAccounts.noKeys', 'No keys yet')} />
      ) : (
        <ul className="divide-y rounded-md border">
          {keys.map((k) => {
            const keyName = toDisplayText(k.name, 120)
            return (
              <li key={k.id} className="flex items-start justify-between gap-3 p-3">
                <div className="min-w-0 space-y-1">
                  <p className="truncate text-body font-medium">{keyName}</p>
                  <p className="text-cap text-muted-foreground">
                    <code className="font-mono">{`${k.key_prefix}…`}</code>
                    {k.expires_at && (
                      <>
                        {', '}
                        {t('settings.serviceAccounts.expiresOn', 'expires {date}', {
                          date: formatDate(k.expires_at),
                        })}
                      </>
                    )}
                  </p>
                  {k.access === 'import' ? (
                    <p className="text-cap text-muted-foreground">
                      {t('settings.apiKeys.access.import', 'Import only')}
                    </p>
                  ) : (
                    <p className="text-cap font-mono text-muted-foreground [overflow-wrap:anywhere]">
                      {k.scopes.join(' ')}
                    </p>
                  )}
                </div>
                <DataTableRowActions
                  title={keyName}
                  label={t('settings.apiKeys.actionsFor', 'Actions for {name}', {
                    name: keyName,
                  })}
                  actions={[
                    {
                      label: t('confirm.apiKey.deleteButton', 'Delete key'),
                      icon: Trash2,
                      destructive: true,
                      route: 'DELETE /api/v1/service-accounts/{id}/api-keys/{key_id}',
                      onClick: () => setPendingDelete({ id: k.id, name: k.name }),
                    },
                  ]}
                />
              </li>
            )
          })}
        </ul>
      )}
      <GenerateKeyDialog
        open={genOpen}
        onOpenChange={setGenOpen}
        onSubmit={(req) => createKey(req)}
        isMutating={creating}
        onCreated={setNewKey}
        title={t('settings.serviceAccounts.generateFor', 'Generate a key for {name}', {
          name: accountName,
        })}
        description={t(
          'settings.serviceAccounts.generateDescription',
          'Only scopes you hold yourself can be given. The secret is shown once.'
        )}
        namePlaceholder={t('settings.serviceAccounts.keyNamePlaceholder', 'Production connector')}
        allowImport
        accountId={account.id}
      />
      <RevealKeyDialog value={newKey} onClose={() => setNewKey('')} />
      <ConfirmDialog
        open={!!pendingDelete}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t('confirm.serviceAccount.deleteKeyTitle', 'Delete the key {name}?', {
          name: pendingDelete ? toDisplayText(pendingDelete.name, 120) : '',
        })}
        desc={t(
          'confirm.serviceAccount.deleteKeyDesc',
          'The integration using this key loses access at once. This cannot be undone.'
        )}
        confirmText={deleting ? t('confirm.deleting', 'Deleting…') : t('confirm.delete', 'Delete')}
        destructive
        isLoading={deleting}
        typeToConfirm={pendingDelete?.name}
        handleConfirm={() => void handleDelete()}
      />
    </section>
  )
}
