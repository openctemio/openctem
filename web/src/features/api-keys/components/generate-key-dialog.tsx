'use client'

/**
 * Generate an API key: name, expiry and scopes, then the one-time reveal.
 * Used for your own keys (settings/api-keys) and for a service account's keys
 * (settings/service-accounts); the caller decides where the key is minted.
 */

import { useOneTimeSecretGuard } from '@/features/shared/components/one-time-secret-guard'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogForm,
  DialogBody,
} from '@/components/ui/dialog'
import { useCopied } from '@/hooks/use-copied'
import { getErrorMessage } from '@/lib/api/error-handler'
import { copyToClipboard } from '@/lib/clipboard'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionLabel } from '@/lib/use-permission-label'
import { useApiKeyPolicy } from '../api/use-api-keys'
import { KeyReachNote } from './key-reach-note'
import { expiryOptionsFor } from '../lib/expiry'
import type { CreateAPIKeyRequest } from '../types/api-key.types'
import { BreakText } from '@/features/shared/components/break-text'
import { AssetGroupSelect } from '@/features/asset-groups/components/asset-group-select'

/**
 * Scopes offered when minting a key. Keys are read-only, so only read scopes are
 * offered (the API refuses any other, and one the caller lacks).
 */
export const API_KEY_SCOPES = ['assets:read', 'findings:read', 'scans:read', 'integrations:read']

const DEFAULT_SCOPES = ['assets:read', 'findings:read']

export function GenerateKeyDialog({
  open,
  onOpenChange,
  onSubmit,
  onCreated,
  isMutating,
  title,
  description,
  namePlaceholder,
  allowImport = false,
  ownKey = false,
  accountId,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  /** Mints the key; resolves to the API response carrying the plaintext once. */
  onSubmit: (req: CreateAPIKeyRequest) => Promise<{ key?: string } | undefined>
  onCreated: (plaintext: string) => void
  isMutating: boolean
  title?: string
  description?: string
  namePlaceholder?: string
  /**
   * Offer "Import only" (a service account's key that may only send scan
   * reports). The API decides; only owners and administrators can mint one.
   */
  allowImport?: boolean
  /** The key belongs to the signed-in person: say how many assets it will see. */
  ownKey?: boolean
  /** The key belongs to this service account: say how many assets it will see. */
  accountId?: string
}) {
  const { t } = useTranslation()
  const permissionLabel = usePermissionLabel()
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const policy = useApiKeyPolicy(open)
  const { options: expiryOptions, defaultValue: defaultExpiry } = expiryOptionsFor(
    policy.data?.max_lifetime_days
  )
  const [expires, setExpires] = useState<string>(defaultExpiry)
  // The organization's maximum arrives after the dialog opens: never keep a
  // choice above it.
  useEffect(() => {
    if (!expiryOptions.some((o) => o.value === expires)) setExpires(defaultExpiry)
  }, [expiryOptions, expires, defaultExpiry])
  const [scopes, setScopes] = useState<string[]>(DEFAULT_SCOPES)
  const [access, setAccess] = useState<'read' | 'import'>('read')
  const [importGroup, setImportGroup] = useState('')
  const [importFormat, setImportFormat] = useState('')
  const importOnly = allowImport && access === 'import'

  function toggleScope(s: string) {
    setScopes((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]))
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!name) return toast.error(t('settings.keys.nameRequired', 'Name is required'))
    if (!importOnly && scopes.length === 0)
      return toast.error(t('settings.apiKeys.scopeRequired', 'Select at least one scope'))
    try {
      const res = await onSubmit(
        importOnly
          ? {
              name,
              description: desc || undefined,
              // An import key's rights are fixed by the server.
              scopes: [],
              expires_in_days: Number(expires),
              access: 'import',
              import_asset_group_id: importGroup || undefined,
              import_format: importFormat.trim() || undefined,
            }
          : {
              name,
              description: desc || undefined,
              scopes,
              expires_in_days: Number(expires),
            }
      )
      onCreated(res?.key ?? '')
      onOpenChange(false)
      setName('')
      setDesc('')
      setExpires(defaultExpiry)
      setScopes(DEFAULT_SCOPES)
      setAccess('read')
      setImportGroup('')
      setImportFormat('')
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('settings.apiKeys.createFailed', 'Could not create the API key'))
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {title ?? t('settings.apiKeys.dialog.title', 'Generate API key')}
          </DialogTitle>
          <DialogDescription>
            {description ??
              t(
                'settings.apiKeys.dialog.description',
                'Scope the key to the minimum permissions needed. The secret is shown once.'
              )}
          </DialogDescription>
        </DialogHeader>
        <DialogForm onSubmit={handleSubmit}>
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="key-name">{t('settings.keys.name', 'Name')}</Label>
              <Input
                id="key-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={
                  namePlaceholder ??
                  t('settings.apiKeys.dialog.namePlaceholder', 'Nightly export script')
                }
                required
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="key-desc">
                {t('settings.keys.descriptionOptional', 'Description (optional)')}
              </Label>
              <Input id="key-desc" value={desc} onChange={(e) => setDesc(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="key-expiry">{t('settings.keys.expires', 'Expires')}</Label>
              <Select value={expires} onValueChange={setExpires}>
                <SelectTrigger id="key-expiry">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {expiryOptions.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {t(o.labelKey, o.label, { days: o.days ?? Number(o.value) })}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {policy.data && (
                <p className="text-xs text-muted-foreground">
                  {t(
                    'settings.apiKeys.maxLifetimeHint',
                    'Your organization allows keys for at most {days} days.',
                    { days: policy.data.max_lifetime_days }
                  )}
                </p>
              )}
            </div>
            {allowImport && (
              <div className="space-y-2">
                <Label htmlFor="key-access">{t('settings.apiKeys.access.label', 'Key can')}</Label>
                <Select value={access} onValueChange={(v) => setAccess(v as 'read' | 'import')}>
                  <SelectTrigger id="key-access">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="read">
                      {t('settings.apiKeys.access.read', 'Read data')}
                    </SelectItem>
                    <SelectItem value="import">
                      {t('settings.apiKeys.access.import', 'Import only')}
                    </SelectItem>
                  </SelectContent>
                </Select>
                {importOnly && (
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'settings.apiKeys.access.importHint',
                      'Sends scan reports only. It cannot read or change anything else.'
                    )}
                  </p>
                )}
              </div>
            )}
            {importOnly ? (
              <>
                <div className="space-y-2">
                  <Label htmlFor="key-import-group">
                    {t('settings.apiKeys.import.group', 'Asset group (optional)')}
                  </Label>
                  <AssetGroupSelect
                    id="key-import-group"
                    value={importGroup}
                    onValueChange={setImportGroup}
                    anyLabel={t('settings.apiKeys.import.anyGroup', 'Any asset')}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="key-import-format">
                    {t('settings.apiKeys.import.format', 'Format (optional)')}
                  </Label>
                  <Input
                    id="key-import-format"
                    value={importFormat}
                    onChange={(e) => setImportFormat(e.target.value)}
                    placeholder={t('settings.apiKeys.import.formatPlaceholder', 'Any format')}
                  />
                </div>
              </>
            ) : (
              <div className="space-y-2">
                <Label id="key-scopes-label">{t('settings.keys.scopes', 'Scopes')}</Label>
                <div
                  className="grid grid-cols-2 gap-2"
                  role="group"
                  aria-labelledby="key-scopes-label"
                >
                  {API_KEY_SCOPES.map((s) => (
                    <label key={s} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        checked={scopes.includes(s)}
                        onCheckedChange={() => toggleScope(s)}
                      />
                      <span className="text-sm">{permissionLabel(s)}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}
            {(ownKey || accountId) && !importOnly && <KeyReachNote accountId={accountId} />}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isMutating}>
              {isMutating
                ? t('settings.keys.generating', 'Generating…')
                : t('settings.keys.generate', 'Generate')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

/** Shows a freshly minted key once, with a copy button. */
export function RevealKeyDialog({ value, onClose }: { value: string; onClose: () => void }) {
  const { t } = useTranslation()
  const { copied, markCopied } = useCopied(1500)
  // Closing before the key was copied asks first (the key is not shown again).
  const [everCopied, setEverCopied] = useState(false)
  const guard = useOneTimeSecretGuard(!!value && !everCopied, onClose, 'key')
  async function copy() {
    if (await copyToClipboard(value)) setEverCopied(true)
    markCopied()
  }
  return (
    <>
      <Dialog open={!!value} onOpenChange={(o) => !o && guard.requestClose()}>
        <DialogContent size="sm" {...guard.contentProps}>
          <DialogHeader>
            <DialogTitle>{t('settings.apiKeys.reveal.title', 'Copy your API key')}</DialogTitle>
            <DialogDescription>
              {t(
                'settings.apiKeys.reveal.description',
                'This is the only time the full key is shown. Store it securely.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="bg-muted flex items-center gap-2 rounded-md p-3">
              <code className="flex-1 [overflow-wrap:anywhere] text-xs">
                <BreakText>{value}</BreakText>
              </code>
              <Button
                size="icon"
                variant="ghost"
                onClick={copy}
                title={t('settings.keys.copy', 'Copy')}
                aria-label={t('settings.apiKeys.reveal.copyLabel', 'Copy key')}
              >
                {copied ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
              </Button>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button onClick={guard.requestClose}>{t('settings.keys.done', 'Done')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {guard.confirm}
    </>
  )
}
