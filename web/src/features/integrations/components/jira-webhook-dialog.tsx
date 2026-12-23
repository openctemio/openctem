'use client'

/**
 * Inbound webhook of one Jira integration: the URL to paste into Jira's
 * webhook form, and its secret. The secret is stored encrypted and never
 * shown again after it is generated: the administrator copies it once (or
 * enters the one Jira generated).
 */

import { useState } from 'react'
import Link from '@/components/link'
import { Copy, KeyRound } from 'lucide-react'
import { toast } from 'sonner'

import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTranslation } from '@/context/i18n-provider'

import {
  useJiraWebhookApi,
  useRotateJiraWebhookSecretApi,
  useSetJiraWebhookSecretApi,
} from '../api/use-integrations-api'
import type { Integration } from '../types/integration.types'
import { refreshTicketSync } from '../api/use-ticket-sync'
import { BreakText } from '@/features/shared/components/break-text'
import { useMappingProfiles } from '@/features/ticket-mapping/api/use-ticket-mapping-api'

const MIN_SECRET_LENGTH = 16
const PROFILE_PAGE = 100

/**
 * Whether status changes from this connection follow the built-in map: no
 * published finding mapping of the connection was found (undefined while
 * unknown, or when the list is longer than one page).
 */
function useOnBuiltInMap(integrationId: string): boolean | undefined {
  const { data } = useMappingProfiles(1, PROFILE_PAGE)
  if (!data || data.total > data.data.length) return undefined
  return !data.data.some(
    (p) =>
      p.integration_id === integrationId && p.object_kind === 'finding' && p.published_version > 0
  )
}

/** The absolute URL Jira must call: the console's origin plus the path. */
export function absoluteWebhookUrl(path: string, origin: string): string {
  return origin.replace(/\/+$/, '') + path
}

function CopyField({ value, label }: { value: string; label: string }) {
  const { t } = useTranslation()
  return (
    <div className="flex items-center gap-2">
      <code className="min-w-0 flex-1 [overflow-wrap:anywhere] rounded bg-muted px-2 py-1.5 font-mono text-xs">
        <BreakText>{value}</BreakText>
      </code>
      <Button
        type="button"
        variant="outline"
        size="icon"
        className="shrink-0"
        aria-label={label}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value)
            toast.success(t('settings.jiraWebhook.copied', 'Copied'))
          } catch {
            toast.error(t('settings.jiraWebhook.copyFailed', 'Could not copy'))
          }
        }}
      >
        <Copy className="h-3.5 w-3.5" />
      </Button>
    </div>
  )
}

export function JiraWebhookDialog({
  integration,
  open,
  onOpenChange,
}: {
  integration: Integration
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const builtInMap = useOnBuiltInMap(integration.id)
  const { data, isLoading, mutate } = useJiraWebhookApi(open ? integration.id : null)
  const { trigger: rotate, isMutating: rotating } = useRotateJiraWebhookSecretApi(integration.id)
  const { trigger: setSecret, isMutating: saving } = useSetJiraWebhookSecretApi(integration.id)
  const [shownSecret, setShownSecret] = useState('')
  const [entered, setEntered] = useState('')
  // Replacing a secret that is set stops the old one at once: ask first.
  const [askReplace, setAskReplace] = useState<'rotate' | 'save' | null>(null)

  const origin = typeof window === 'undefined' ? '' : window.location.origin
  const url = data ? absoluteWebhookUrl(data.webhook_url, origin) : ''

  async function handleRotate() {
    try {
      const res = await rotate()
      setShownSecret(res?.webhook_secret ?? '')
      await Promise.all([mutate(), refreshTicketSync(integration.id)])
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('settings.jiraWebhook.rotateFailed', 'Could not generate a secret'))
      )
    }
  }

  async function handleSave() {
    try {
      await setSecret({ secret: entered.trim() })
      setEntered('')
      setShownSecret('')
      toast.success(t('settings.jiraWebhook.saved', 'Secret saved'))
      await Promise.all([mutate(), refreshTicketSync(integration.id)])
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('settings.jiraWebhook.saveFailed', 'Could not save the secret'))
      )
    }
  }

  const enteredValid = entered.trim().length >= MIN_SECRET_LENGTH && !/\s/.test(entered.trim())

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          setShownSecret('')
          setEntered('')
        }
        onOpenChange(next)
      }}
    >
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {t('settings.jiraWebhook.title', 'Inbound webhook: {name}', { name: integration.name })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'settings.jiraWebhook.description',
              'Create a webhook in Jira (System > WebHooks) with this URL and secret, for the issue updated, comment created and comment updated events. Jira signs each delivery with the secret; deliveries without a valid signature are refused.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-5">
          <p className="text-sm text-muted-foreground" data-testid="jira-turns-on-note">
            {t('settings.jiraWebhook.turnsOnHint')}
          </p>
          {builtInMap && (
            <p className="text-sm text-muted-foreground" data-testid="jira-builtin-map-note">
              {t(
                'settings.jiraWebhook.builtInMap',
                'This connection has no ticket mapping, so Jira statuses follow the built-in rules. A move to Done, Resolved or Closed only claims a fix: {product} verifies it with a retest or a reviewer before the finding closes.'
              )}{' '}
              <Link
                href="/settings/integrations/ticketing#field-mapping"
                className="text-primary underline-offset-4 hover:underline"
              >
                {t(
                  'settings.jiraWebhook.mappingsLink',
                  'Create a ticket mapping to choose per status'
                )}
              </Link>
            </p>
          )}
          {isLoading || !data ? (
            <Skeleton className="h-24 w-full" />
          ) : (
            <>
              <div className="space-y-1.5">
                <Label>{t('settings.jiraWebhook.url', 'Webhook URL')}</Label>
                <CopyField
                  value={url}
                  label={t('settings.jiraWebhook.copyUrl', 'Copy the webhook URL')}
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <Label>{t('settings.jiraWebhook.secret', 'Secret')}</Label>
                  {data.has_secret ? (
                    <Badge variant="secondary">{t('settings.jiraWebhook.secretSet', 'Set')}</Badge>
                  ) : (
                    <Badge variant="outline">
                      {t('settings.jiraWebhook.secretNotSet', 'Not set')}
                    </Badge>
                  )}
                </div>
                {shownSecret ? (
                  <div className="space-y-1.5">
                    <CopyField
                      value={shownSecret}
                      label={t('settings.jiraWebhook.copySecret', 'Copy the secret')}
                    />
                    <p className="text-xs text-warning">
                      {t(
                        'settings.jiraWebhook.shownOnce',
                        'Copy it now and paste it into Jira. It is not shown again.'
                      )}
                    </p>
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    {data.has_secret
                      ? t(
                          'settings.jiraWebhook.hiddenHint',
                          'The secret is stored encrypted and never shown again. Generate a new one, or enter the one from Jira, to replace it; the old one stops working at once.'
                        )
                      : t(
                          'settings.jiraWebhook.noneHint',
                          'No secret yet: every delivery is refused until one is set.'
                        )}
                  </p>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => (data.has_secret ? setAskReplace('rotate') : void handleRotate())}
                  disabled={rotating}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {data.has_secret
                    ? t('settings.jiraWebhook.rotate', 'Generate a new secret')
                    : t('settings.jiraWebhook.generate', 'Generate a secret')}
                </Button>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="jira-webhook-secret">
                  {t('settings.jiraWebhook.enterLabel', 'Or enter the secret from Jira')}
                </Label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    id="jira-webhook-secret"
                    type="password"
                    autoComplete="off"
                    value={entered}
                    onChange={(e) => setEntered(e.target.value)}
                    placeholder={t(
                      'settings.jiraWebhook.enterPlaceholder',
                      'At least 16 characters, no spaces'
                    )}
                  />
                  <Button
                    type="button"
                    onClick={() => (data.has_secret ? setAskReplace('save') : void handleSave())}
                    disabled={!enteredValid || saving}
                  >
                    {t('settings.jiraWebhook.save', 'Save secret')}
                  </Button>
                </div>
              </div>
            </>
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('settings.jiraWebhook.close', 'Close')}
          </Button>
        </DialogFooter>
      </DialogContent>
      <ConfirmDialog
        open={askReplace !== null}
        onOpenChange={(next) => !next && setAskReplace(null)}
        destructive
        title={
          askReplace === 'save'
            ? t('confirm.jiraWebhook.saveTitle', undefined, { name: integration.name })
            : t('confirm.jiraWebhook.rotateTitle', undefined, { name: integration.name })
        }
        desc={t(
          askReplace === 'save' ? 'confirm.jiraWebhook.saveDesc' : 'confirm.jiraWebhook.rotateDesc'
        )}
        confirmText={
          askReplace === 'save'
            ? t('confirm.jiraWebhook.saveBtn')
            : t('confirm.jiraWebhook.rotateBtn')
        }
        handleConfirm={async () => {
          const action = askReplace
          setAskReplace(null)
          if (action === 'save') await handleSave()
          else await handleRotate()
        }}
      />
    </Dialog>
  )
}
