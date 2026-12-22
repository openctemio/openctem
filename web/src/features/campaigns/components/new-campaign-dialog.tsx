'use client'

/**
 * New campaign: what do you want to do (Test or Fix), which type, a name,
 * what is tested (a Test campaign's checklists start from it) and dates.
 * "Starts with" says only what the server will really add. Everything else is
 * set on the campaign's own page, where it opens after the create. The
 * campaign is created through its kind's own route, which checks the
 * permission again.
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { TargetCheckboxes } from '@/features/pentest/components/target-checkboxes'
import {
  useChecklistTemplates,
  useDefaultChecklistTemplates,
} from '@/features/pentest/api/use-checklists'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { OFFERED_TYPES, createCampaign, type CampaignKind } from '../api/campaigns-api'
import { useKindLabel, useTypeHint, useTypeLabel } from '../lib/labels'

/**
 * What a new Test campaign starts with, from the same defaults the server
 * applies at create: the checklists of the targets, and the sharing level.
 * When the checklists cannot be read the line leaves them out.
 */
function StartsWith({ targets }: { targets: string[] }) {
  const { t } = useTranslation()
  const { data: templates } = useChecklistTemplates()
  const { data: defaults, error } = useDefaultChecklistTemplates(targets)
  const tlp = 'TLP:AMBER'
  let text: string
  if (error || !defaults) {
    text = t('campaigns.new.startsWithTlp', 'Starts with sharing level {tlp}.', { tlp })
  } else {
    const names = defaults.template_ids
      .map((id) => templates?.data?.find((x) => x.id === id)?.name ?? '')
      .filter(Boolean)
    if (names.length) {
      text = t('campaigns.new.startsWithChecklists', 'Starts with {names}. Sharing level {tlp}.', {
        names: names.join(', '),
        tlp,
      })
    } else if (defaults.template_ids.length === 0) {
      text = t('campaigns.new.startsWithNone', 'Starts with no checklists. Sharing level {tlp}.', {
        tlp,
      })
    } else {
      // Some checklists start, but their names could not be read: say nothing about them.
      text = t('campaigns.new.startsWithTlp', 'Starts with sharing level {tlp}.', { tlp })
    }
  }
  return (
    <p className="text-cap text-muted-foreground" data-testid="new-campaign-starts-with">
      {text}
    </p>
  )
}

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
  const [type, setType] = useState<string>(OFFERED_TYPES[kinds[0] ?? 'test'][0])
  const [name, setName] = useState('')
  const [targets, setTargets] = useState<string[]>([])
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [nameError, setNameError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<{ sentence: string; reference?: string } | null>(null)

  useEffect(() => {
    if (!open) return
    const first = initialKind && kinds.includes(initialKind) ? initialKind : (kinds[0] ?? 'test')
    setKind(first)
    setType(OFFERED_TYPES[first][0])
    setName('')
    setTargets([])
    setStart('')
    setEnd('')
    setNameError(null)
    setFailure(null)
  }, [open, initialKind, kinds])

  const chooseKind = (next: CampaignKind) => {
    setKind(next)
    setType(OFFERED_TYPES[next][0])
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
  const hint = typeHint(type)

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
      const id = await createCampaign({ kind, type, name, start, end, targets })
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
      <DialogContent size="md" data-testid="new-campaign-dialog">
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
              <Label htmlFor={`${ids}-type`}>{t('campaigns.new.type', 'Type')}</Label>
              <Select value={type} onValueChange={setType}>
                <SelectTrigger id={`${ids}-type`} data-testid="new-campaign-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {OFFERED_TYPES[kind].map((key) => (
                    <SelectItem key={key} value={key}>
                      {typeLabel(key)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {hint && <p className="text-cap text-muted-foreground">{hint}</p>}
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
            {kind === 'test' && <TargetCheckboxes value={targets} onChange={setTargets} />}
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
            {kind === 'test' && <StartsWith targets={targets} />}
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
