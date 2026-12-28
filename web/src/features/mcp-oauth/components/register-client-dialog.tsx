'use client'

import { useRef, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { ChoiceGroup } from '@/components/ui/choice-group'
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
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'

import { createOrgClient, type McpOrgClient } from '../api/connections'
import { CALLBACK_PORT } from '../lib/client-snippets'
import { computerAddresses, firstBadAddress, MAX_RETURN_ADDRESSES } from '../lib/return-address'
import { CopyButton } from './snippet-block'

const COMPUTER = computerAddresses(CALLBACK_PORT).join('\n')

/** Redirect URIs, one per line. */
export function parseRedirectUris(text: string): string[] {
  return text
    .split(/\s+/)
    .map((u) => u.trim())
    .filter(Boolean)
}

interface RegisterClientDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Goes to the steps of connecting it, after the client id was shown. */
  onContinue: () => void
}

/**
 * Registers an application of the organization, then shows its client id and
 * what comes next. An address the server refuses is explained at the field
 * while typing; the server still decides.
 */
export function RegisterClientDialog({
  open,
  onOpenChange,
  onContinue,
}: RegisterClientDialogProps) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [where, setWhere] = useState<'computer' | 'https'>('computer')
  const [uris, setUris] = useState(COMPUTER)
  const [saving, setSaving] = useState(false)
  const [tried, setTried] = useState(false)
  const form = useRef<HTMLDivElement>(null)
  const example = useExamplePlaceholder()
  const [created, setCreated] = useState<McpOrgClient | null>(null)

  const addresses = parseRedirectUris(uris)
  const bad = firstBadAddress(addresses)
  let problem: string | null = null
  if (bad) {
    const address = bad.address.length > 80 ? `${bad.address.slice(0, 80)}...` : bad.address
    problem = {
      format: t(
        'mcp.orgClients.badFormat',
        'This is not a complete address: {address}. Write it like https://assistant.example.com/callback.',
        { address }
      ),
      extra: t(
        'mcp.orgClients.badExtra',
        'Leave out the part after # and any user name: {address}.',
        { address }
      ),
      http: t(
        'mcp.orgClients.badHttp',
        'http works only with 127.0.0.1, [::1] or localhost, because others on the network could read the sign-in code. Use https for {address}.',
        { address }
      ),
      scheme: t(
        'mcp.orgClients.badScheme',
        'An address starts with https, or with http on this computer: {address}.',
        { address }
      ),
    }[bad.problem]
  } else if (addresses.length > MAX_RETURN_ADDRESSES) {
    problem = t('mcp.orgClients.tooMany', 'At most {max} addresses.', { max: MAX_RETURN_ADDRESSES })
  } else if (tried && addresses.length === 0) {
    problem = t('mcp.orgClients.urisRequired', 'Enter at least one address')
  }
  const nameError = fieldErrorProps(
    'mcp-client-name',
    tried && !name.trim() ? t('mcp.orgClients.nameRequired', 'Give it a name') : null
  )

  const whereTitle = t('mcp.orgClients.where', 'Where does the sign-in return to?')

  const change = (next: boolean) => {
    if (saving) return
    onOpenChange(next)
    if (!next) {
      setName('')
      setWhere('computer')
      setUris(COMPUTER)
      setCreated(null)
      setTried(false)
    }
  }

  const register = async () => {
    // Pressed too early: say what is missing and go there.
    setTried(true)
    if (!name.trim() || addresses.length === 0 || problem) {
      focusFirstInvalid(form.current)
      return
    }
    setSaving(true)
    try {
      setCreated(await createOrgClient(name.trim(), addresses))
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('mcp.orgClients.registerFailed', 'Could not register the application')
        )
      )
    } finally {
      setSaving(false)
    }
  }

  const idLabel = t('mcp.own.clientId', 'Client id')
  return (
    <Dialog open={open} onOpenChange={change}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {created
              ? t('mcp.orgClients.doneTitle', '{name} is registered', { name: created.name })
              : t('mcp.orgClients.dialogTitle', 'Register an application')}
          </DialogTitle>
          <DialogDescription>
            {created
              ? t(
                  'mcp.orgClients.doneDesc',
                  'Put this id into its settings; it is not a secret and stays on the Applications tab.'
                )
              : t(
                  'mcp.orgClients.dialogDesc',
                  'For an AI agent or application your organization runs itself.'
                )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {created ? (
            <div className="space-y-5">
              <div className="space-y-2">
                <Label>{idLabel}</Label> {/* label-group-ok: heads a value to copy */}
                <div className="bg-muted flex flex-wrap items-center gap-2 rounded-md p-4 max-md:justify-between">
                  <code className="text-section no-scrollbar min-w-0 overflow-x-auto whitespace-nowrap">
                    {created.client_id}
                  </code>
                  <CopyButton value={created.client_id} label={idLabel} />
                </div>
              </div>
              <div className="space-y-2">
                <p className="text-sm font-medium">{t('mcp.orgClients.whatNext', 'What next')}</p>
                <ol className="list-decimal space-y-1 ps-5 text-sm">
                  <li>
                    {t(
                      'mcp.orgClients.next1',
                      'Paste the id and the MCP address into its settings.'
                    )}
                  </li>
                  <li>{t('mcp.orgClients.next2', 'Start it and sign in.')}</li>
                  <li>{t('mcp.orgClients.next3', 'Check the connection.')}</li>
                </ol>
              </div>
            </div>
          ) : (
            <div ref={form} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="mcp-client-name">{t('mcp.orgClients.name', 'Name')}</Label>
                <Input
                  id="mcp-client-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t('mcp.orgClients.namePlaceholder', 'e.g. Analysis')}
                  {...nameError.control}
                />
                <FieldError {...nameError.message} />
              </div>
              <div className="space-y-2">
                <Label>{whereTitle}</Label> {/* label-group-ok: heads the choice */}
                <ChoiceGroup
                  label={whereTitle}
                  value={where}
                  onValueChange={(v) => {
                    setWhere(v)
                    // Fill in or clear only what the person did not write.
                    if (v === 'https' && uris.trim() === COMPUTER) setUris('')
                    if (v === 'computer' && !uris.trim()) setUris(COMPUTER)
                  }}
                  options={[
                    {
                      value: 'computer',
                      label: t('mcp.orgClients.onComputer', 'It runs on a computer'),
                    },
                    {
                      value: 'https',
                      label: t('mcp.orgClients.onHttps', 'It has an https address'),
                    },
                  ]}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="mcp-client-uris">
                  {t('mcp.orgClients.uris', 'Return addresses, one per line')}
                </Label>
                <Textarea
                  id="mcp-client-uris"
                  rows={3}
                  className="font-mono text-xs"
                  value={uris}
                  onChange={(e) => setUris(e.target.value)}
                  aria-invalid={!!problem}
                  aria-describedby="mcp-client-uris-help"
                  placeholder={example('https://assistant.example.com/callback')}
                />
                <p
                  id="mcp-client-uris-help"
                  role={problem ? 'alert' : undefined}
                  className={cn(
                    'text-xs [overflow-wrap:anywhere]',
                    problem ? 'text-destructive' : 'text-muted-foreground'
                  )}
                >
                  {problem ??
                    (where === 'computer'
                      ? t(
                          'mcp.orgClients.computerHint',
                          'Any port works; the part after it, here /callback, must match exactly.'
                        )
                      : t('mcp.orgClients.httpsHint', 'Must be exactly the address it uses.'))}
                </p>
              </div>
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          {created ? (
            <>
              <Button variant="outline" onClick={() => change(false)}>
                {t('mcp.orgClients.close', 'Close')}
              </Button>
              <Button
                onClick={() => {
                  change(false)
                  onContinue()
                }}
              >
                {t('mcp.orgClients.toSteps', 'Go to the next step')}
              </Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => change(false)} disabled={saving}>
                {t('mcp.common.cancel', 'Cancel')}
              </Button>
              <Button onClick={() => void register()} disabled={saving}>
                {saving && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
                {t('mcp.orgClients.register', 'Register')}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
