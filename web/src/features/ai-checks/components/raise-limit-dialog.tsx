'use client'

import { useState } from 'react'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import type { AICheck } from '../types'
import { suggestedLimit } from './ready-screen'

export function RaiseLimitDialog({
  check,
  onClose,
  onSave,
}: {
  check: AICheck
  onClose: () => void
  onSave: (limit: number) => Promise<void>
}) {
  const { t } = useTranslation()
  const [typed, setTyped] = useState(() =>
    formatNumber(check.used_tokens + suggestedLimit(check.estimate?.tokens ?? 0))
  )
  const [saving, setSaving] = useState(false)
  const limit = Number(typed.replace(/[^0-9]/g, ''))
  const enough = limit > check.used_tokens
  return (
    <Dialog open onOpenChange={(open) => !open && !saving && onClose()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('aiWork.action.raiseLimit', 'Raise the limit')}</DialogTitle>
          <DialogDescription>
            {t('aiWork.limit.used', 'Tokens used so far: {used}. Then the work goes on.', {
              used: formatNumber(check.used_tokens),
            })}
          </DialogDescription>
        </DialogHeader>
        <DialogForm
          onSubmit={(e) => {
            e.preventDefault()
            if (!enough || saving) return
            setSaving(true)
            void onSave(limit).finally(() => setSaving(false))
          }}
        >
          <DialogBody className="space-y-2">
            <Label htmlFor="ai-check-new-limit">
              {t('aiWork.ready.limit', 'Stop when this many tokens are used')}
            </Label>
            <Input
              id="ai-check-new-limit"
              inputMode="numeric"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              aria-invalid={!enough || undefined}
              aria-describedby={enough ? undefined : 'ai-check-limit-low'}
            />
            {!enough && (
              <p id="ai-check-limit-low" className="text-destructive text-sm">
                {t('aiWork.limit.low', 'The new limit must be higher than what is used.')}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={saving || !enough}>
              {t('aiWork.limit.save', 'Raise and continue')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
