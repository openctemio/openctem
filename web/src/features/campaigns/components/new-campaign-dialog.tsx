'use client'

/**
 * New campaign: what do you want to do (Test or Fix), which type, then a
 * name and dates. Everything else takes the type's defaults and is set on
 * the campaign's own page, where it opens after the create. The campaign is
 * created through its kind's own route, which checks the permission again.
 */

import { useEffect, useId, useMemo, useState } from 'react'
import { Loader2 } from 'lucide-react'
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
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ChoiceGroup } from '@/components/ui/choice-group'
import { OptionCards } from '@/components/ui/option-cards'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { CAMPAIGN_TYPES, createCampaign, type CampaignKind } from '../api/campaigns-api'
import { useKindLabel, useTypeHint, useTypeLabel } from '../lib/labels'

export function NewCampaignDialog({
  open,
  onOpenChange,
  kinds,
  initialKind,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The kinds the person may create; the choice is left out when there is one. */
  kinds: readonly CampaignKind[]
  /** The kind chosen when the dialog opens (the list's Kind filter). */
  initialKind?: CampaignKind
  onCreated: (kind: CampaignKind, id: string) => void
}) {
  const { t } = useTranslation()
  const kindLabel = useKindLabel()
  const typeLabel = useTypeLabel()
  const typeHint = useTypeHint()
  const ids = useId()
  const [kind, setKind] = useState<CampaignKind>(kinds[0] ?? 'test')
  const [type, setType] = useState<string>(CAMPAIGN_TYPES[kinds[0] ?? 'test'][0])
  const [name, setName] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [nameError, setNameError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<{ sentence: string; reference?: string } | null>(null)

  useEffect(() => {
    if (!open) return
    const first = initialKind && kinds.includes(initialKind) ? initialKind : (kinds[0] ?? 'test')
    setKind(first)
    setType(CAMPAIGN_TYPES[first][0])
    setName('')
    setStart('')
    setEnd('')
    setNameError(null)
    setFailure(null)
  }, [open, initialKind, kinds])

  const chooseKind = (next: CampaignKind) => {
    setKind(next)
    setType(CAMPAIGN_TYPES[next][0])
  }

  const kindOptions = useMemo(
    () =>
      kinds.map((k) => ({
        value: k,
        label: kindLabel(k),
        hint:
          k === 'test'
            ? t('campaigns.new.testHint', 'Find weaknesses and prove them.')
            : t('campaigns.new.fixHint', 'Get a known problem fixed by a date.'),
      })),
    [kinds, kindLabel, t]
  )
  const typeOptions = useMemo(
    () =>
      CAMPAIGN_TYPES[kind].map((key) => ({
        key,
        label: typeLabel(key),
        hint: typeHint(key) || undefined,
      })),
    [kind, typeLabel, typeHint]
  )

  const badDates = !!start && !!end && end < start
  const nameField = fieldErrorProps(`${ids}-name`, nameError)

  const submit = async () => {
    if (busy) return
    if (!name.trim()) {
      setNameError(t('campaigns.new.nameMissing', 'Enter a name for the campaign.'))
      document.getElementById(`${ids}-name`)?.focus()
      return
    }
    if (badDates) {
      document.getElementById(`${ids}-end`)?.focus()
      return
    }
    setBusy(true)
    setFailure(null)
    try {
      const id = await createCampaign({ kind, type, name, start, end })
      onOpenChange(false)
      onCreated(kind, id)
    } catch (err) {
      setFailure({
        sentence: getErrorMessage(err, t('campaigns.new.failed', 'Could not create the campaign.')),
        reference: err instanceof ApiClientError ? err.requestId : undefined,
      })
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="lg" data-testid="new-campaign-dialog">
        <DialogHeader>
          <DialogTitle>{t('campaigns.new.title', 'New campaign')}</DialogTitle>
          <DialogDescription>
            {t('campaigns.new.question', 'What do you want to do?')}
          </DialogDescription>
        </DialogHeader>
        <DialogForm
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <DialogBody className="space-y-5">
            {kinds.length > 1 && (
              <ChoiceGroup<CampaignKind>
                label={t('campaigns.new.question', 'What do you want to do?')}
                value={kind}
                options={kindOptions}
                onValueChange={chooseKind}
                data-testid="new-campaign-kind"
              />
            )}
            <div className="space-y-1.5">
              <Label id={`${ids}-type`}>{t('campaigns.new.type', 'Type')}</Label>
              <OptionCards
                value={type}
                onChange={setType}
                options={typeOptions}
                labelledBy={`${ids}-type`}
                className="sm:grid-cols-2"
                data-testid="new-campaign-type"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`${ids}-name`}>{t('campaigns.new.name', 'Name')}</Label>
              <Input
                id={`${ids}-name`}
                value={name}
                maxLength={255}
                required
                aria-required
                {...nameField.control}
                onChange={(e) => {
                  setName(e.target.value)
                  setNameError(null)
                }}
              />
              <FieldError {...nameField.message} />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor={`${ids}-start`}>{t('campaigns.new.start', 'Start date')}</Label>
                <Input
                  id={`${ids}-start`}
                  type="date"
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor={`${ids}-end`}>
                  {kind === 'fix'
                    ? t('campaigns.new.due', 'Due date')
                    : t('campaigns.new.end', 'End date')}
                </Label>
                <Input
                  id={`${ids}-end`}
                  type="date"
                  value={end}
                  min={start || undefined}
                  aria-invalid={badDates || undefined}
                  aria-describedby={badDates ? `${ids}-end-error` : undefined}
                  onChange={(e) => setEnd(e.target.value)}
                />
                {badDates && (
                  <p id={`${ids}-end-error`} className="text-cap text-destructive">
                    {t('campaigns.new.endBeforeStart', 'Pick a date on or after the start.')}
                  </p>
                )}
              </div>
            </div>
            <p className="text-cap text-muted-foreground">
              {t(
                'campaigns.new.defaults',
                'Scope, people and the rest use the type defaults. Change them on the campaign page.'
              )}
            </p>
          </DialogBody>
          <DialogSubmitError message={failure?.sentence} requestId={failure?.reference} />
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={busy}
            >
              {t('campaigns.new.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={busy}>
              {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
              {t('campaigns.new.create', 'Create')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
