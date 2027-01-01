'use client'

import { useState } from 'react'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'

import type { SSOProvider } from './types'

export function SetupKindDialog({
  providers,
  onCancel,
  onContinue,
}: {
  /** The providers that have no setup yet. */
  providers: SSOProvider[]
  onCancel: () => void
  onContinue: (provider: SSOProvider) => void
}) {
  const { t } = useTranslation()
  const [provider, setProvider] = useState(providers[0])
  const options = {
    entra_id: {
      label: t('settings.ssoSetup.kind.entra', 'Microsoft, with your own app'),
      hint: t(
        'settings.ssoSetup.kind.entraHint',
        'When your company sets its own rules for the app at Microsoft.'
      ),
    },
    // i18n-ok: product name
    google_workspace: { label: 'Google Workspace', hint: '' },
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent size="sm">
        <DialogForm
          onSubmit={(e) => {
            e.preventDefault()
            onContinue(provider)
          }}
        >
          <DialogHeader>
            <DialogTitle>
              {t('settings.ssoSetup.kind.title', 'What do people sign in with at work?')}
            </DialogTitle>
          </DialogHeader>
          <DialogBody>
            <RadioGroup
              aria-label={t('settings.ssoSetup.kind.legend', 'Provider')}
              value={provider}
              onValueChange={(v) => setProvider(v as SSOProvider)}
            >
              {providers.map((p) => (
                <Label key={p} className="flex items-start gap-3 rounded-md border p-3">
                  <RadioGroupItem value={p} className="mt-0.5" />
                  <span className="space-y-1">
                    <span className="block">{options[p].label}</span>
                    {options[p].hint && (
                      <span className="text-muted-foreground block text-sm font-normal">
                        {options[p].hint}
                      </span>
                    )}
                  </span>
                </Label>
              ))}
            </RadioGroup>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onCancel}>
              {t('settings.ssoSetup.cancel', 'Cancel')}
            </Button>
            <Button type="submit">{t('settings.ssoSetup.continue', 'Continue')}</Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
