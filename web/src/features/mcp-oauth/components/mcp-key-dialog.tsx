'use client'

import { useEffect, useState } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { OptionCards } from '@/components/ui/option-cards'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { useApiKeyPolicy, useCreateApiKey } from '@/features/api-keys/api/use-api-keys'
import { expiryOptionsFor } from '@/features/api-keys/lib/expiry'
import { getErrorMessage } from '@/lib/api/error-handler'

import { useMyReach } from '../api/connections'
import { NoAssetsNote } from './no-assets-note'

// A minted MCP key carries exactly the read scopes below, nothing more. The
// user picks the key's purpose so it maps to what the server's MCP tools and
// prompts require. Scope strings mirror the backend permission constants
// (src/lib/permissions/constants.ts).
type PresetId = 'general' | 'pentest'

const KEY_PRESETS: Record<PresetId, string[]> = {
  general: ['findings:read', 'assets:read', 'compliance:frameworks:read'],
  pentest: [
    'pentest:campaigns:read',
    'pentest:findings:read',
    'pentest:retests:read',
    'pentest:templates:read',
  ],
}

interface McpKeyDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Every MCP request is refused until an owner turns MCP on. */
  mcpOff: boolean
  canJoin: boolean
  onCreated: (key: string) => void
  /** Leaves the key and shows how to sign in with the browser. */
  onSignIn: () => void
}

/** Makes a read-only key for a job, and says first what it would see. */
export function McpKeyDialog({
  open,
  onOpenChange,
  mcpOff,
  canJoin,
  onCreated,
  onSignIn,
}: McpKeyDialogProps) {
  const { t } = useTranslation()
  const defaultName = (id: PresetId) =>
    id === 'general'
      ? t('mcp.key.defaultName.general', 'MCP read access')
      : t('mcp.key.defaultName.pentest', 'Pentest report writer')
  const [preset, setPreset] = useState<PresetId>('general')
  const [name, setName] = useState(() => defaultName('general'))
  const policy = useApiKeyPolicy(open)
  const { options: expiryOptions, defaultValue: defaultExpiry } = expiryOptionsFor(
    policy.data?.max_lifetime_days
  )
  const [expiry, setExpiry] = useState<string>(defaultExpiry)
  // Never keep a choice above the organization's maximum once it is known.
  useEffect(() => {
    if (!expiryOptions.some((o) => o.value === expiry)) setExpiry(defaultExpiry)
  }, [expiryOptions, expiry, defaultExpiry])
  const { trigger, isMutating } = useCreateApiKey()
  const reach = useMyReach(open)
  // A pentest key reads campaigns, which do not depend on the assets.
  const assets = preset === 'general' ? reach.data?.visible_assets : undefined

  // Switching purpose swaps the default key name unless the user typed one.
  const changePreset = (next: PresetId) => {
    const isDefault = (Object.keys(KEY_PRESETS) as PresetId[]).some(
      (id) => defaultName(id) === name.trim()
    )
    if (isDefault || !name.trim()) setName(defaultName(next))
    setPreset(next)
  }

  const create = async () => {
    const trimmed = name.trim()
    if (!trimmed) {
      toast.error(t('mcp.key.nameRequired', 'Give the key a name'))
      return
    }
    try {
      const res = await trigger({
        name: trimmed,
        description: t('mcp.key.description', 'MCP connection key (read-only AI access)'),
        scopes: KEY_PRESETS[preset],
        expires_in_days: Number(expiry),
      })
      if (res?.key) onCreated(res.key)
      onOpenChange(false)
      toast.success(t('mcp.key.created', 'Key generated. Copy it now: it is shown only once.'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('mcp.key.createFailed', 'Could not generate the key')))
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('mcp.key.dialogTitle', 'Generate an MCP key')}</DialogTitle>
          <DialogDescription>
            {t(
              'mcp.key.dialogDesc',
              'For a job without a person. The key only reads and stops when you are no longer a member.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            {mcpOff && (
              <p
                role="note"
                className="flex items-start gap-2 rounded-md border p-3 text-sm"
                data-testid="mcp-key-off"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
                {t(
                  'mcp.key.offWarning',
                  'MCP is turned off for this organization: the server refuses this key until an owner turns MCP on under Policy.'
                )}
              </p>
            )}
            <div className="space-y-2">
              <Label id="mcp-key-purpose">{t('mcp.key.purpose', 'What is the key for?')}</Label>
              <OptionCards
                labelledBy="mcp-key-purpose"
                value={preset}
                onChange={changePreset}
                options={[
                  {
                    key: 'general',
                    label: t('mcp.key.preset.general', 'Read findings and assets'),
                    hint: t('mcp.key.preset.generalHint', 'Findings, assets, compliance'),
                  },
                  {
                    key: 'pentest',
                    label: t('mcp.key.preset.pentest', 'Write pentest reports'),
                    hint: t(
                      'mcp.key.preset.pentestHint',
                      'Campaigns, pentest findings, retests, templates'
                    ),
                  },
                ]}
              />
            </div>
            {assets === 0 && (
              <NoAssetsNote
                of="key"
                fullData={reach.data?.full_data ?? false}
                canJoin={canJoin}
                onSignIn={onSignIn}
              />
            )}
            {!!assets && (
              <p className="text-muted-foreground text-xs">
                {t(
                  'mcp.reach.keySome',
                  'This key will see {count, plural, one {# asset} other {# assets}}: those of your teams and those you own.',
                  { count: assets }
                )}
              </p>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="mcp-key-name">{t('mcp.key.name', 'Name')}</Label>
                <Input
                  id="mcp-key-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t('mcp.key.namePlaceholder', 'e.g. Report script')}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="mcp-key-expiry">{t('mcp.key.expires', 'Expires')}</Label>
                <Select value={expiry} onValueChange={setExpiry}>
                  <SelectTrigger id="mcp-key-expiry" className="w-full">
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
              </div>
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={isMutating}>
            {t('mcp.common.cancel', 'Cancel')}
          </Button>
          <Button
            variant={assets === 0 ? 'outline' : 'default'}
            onClick={() => void create()}
            disabled={isMutating}
          >
            {isMutating && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
            {assets === 0
              ? t('mcp.key.generateAnyway', 'Generate anyway')
              : t('mcp.key.generate', 'Generate key')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
