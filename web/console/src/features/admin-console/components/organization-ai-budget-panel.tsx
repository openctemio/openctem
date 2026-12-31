'use client'

import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared'
import { formatDate, formatNumber } from '@/lib/app-locale'
import { removeAIBudget, saveAIBudget, useAIBudget, type AIBudget } from '../api/use-ai-budget'

/** The largest number the server takes. */
const MOST = 1_000_000_000_000

interface Props {
  tenantId: string
  canManage: boolean
}

/**
 * Console > Organizations > an organization > Limits: the AI tokens of each
 * month, with what is used and left. A change holds from the next AI call on.
 */
export function OrganizationAIBudgetPanel({ tenantId, canManage }: Props) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useAIBudget(tenantId)
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const title = t('admin.org.aiBudget.title', 'AI tokens')

  if (error) return <ErrorState title={title} error={error} onRetry={() => void mutate()} />
  if (isLoading || !data) return <Skeleton className="h-40 w-full" />

  const unlimited = data.monthly_tokens === 0
  const noLimit = t('admin.org.aiBudget.noLimit', 'No limit')
  const own = data.own_provider === true
  const notApplied = t('admin.org.aiBudget.notApplied', 'Does not apply')
  const useDefault = t('admin.org.aiBudget.useDefault', 'Use the default')
  const failed = (e: unknown) =>
    toast.error(
      e instanceof Error
        ? e.message
        : t('admin.org.aiBudget.failed', 'Could not change the AI tokens')
    )
  const remove = async () => {
    try {
      await mutate(await removeAIBudget(tenantId), { revalidate: false })
      setRemoving(false)
      toast.success(t('admin.org.aiBudget.saved', 'AI tokens changed'))
    } catch (e) {
      failed(e)
    }
  }

  const figures = [
    {
      label: t('admin.org.aiBudget.each', 'Each month'),
      value: own ? notApplied : unlimited ? noLimit : formatNumber(data.monthly_tokens),
      note: data.set_by_administrator
        ? t('limits.console.origin.setByOperator', 'Set by an administrator')
        : t('admin.org.aiBudget.default', 'Default of this installation'),
    },
    { label: t('admin.org.aiBudget.used', 'Used this month'), value: formatNumber(data.used) },
    {
      label: t('admin.org.aiBudget.left', 'Left'),
      value: own ? notApplied : unlimited ? noLimit : formatNumber(data.left),
    },
    {
      label: t('admin.org.aiBudget.restarts', 'Starts again'),
      value: formatDate(data.resets_at, { dateStyle: 'medium', timeZone: 'UTC' }),
    },
  ]

  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>
          {own
            ? t(
                'admin.org.aiBudget.ownKey',
                'This organization uses its own AI key. The monthly number does not apply to it unless it changes to the platform AI.'
              )
            : data.enforced
              ? t(
                  'admin.org.aiBudget.description',
                  'When the tokens of a month are used up, AI work waits for the next month.'
                )
              : t(
                  'admin.org.aiBudget.notEnforced',
                  'The AI budget is switched off on this installation. Nothing is refused.'
                )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid gap-x-6 gap-y-3 text-body sm:grid-cols-2 lg:grid-cols-4">
          {figures.map((f) => (
            <div key={f.label}>
              <dt className="text-muted-foreground">{f.label}</dt>
              <dd className="tabular-nums">{f.value}</dd>
              {f.note && <dd className="text-cap text-muted-foreground">{f.note}</dd>}
            </div>
          ))}
        </dl>
        {canManage ? (
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => setEditing(true)}>
              {t('limits.console.org.actions', 'Change')}
            </Button>
            {data.set_by_administrator && (
              <Button variant="ghost" onClick={() => setRemoving(true)}>
                {useDefault}
              </Button>
            )}
          </div>
        ) : (
          <p className="text-body text-muted-foreground">
            {t(
              'limits.console.org.needsOps',
              'Changing a limit needs a role that includes it. Elevate first.'
            )}
          </p>
        )}
      </CardContent>
      {editing && (
        <BudgetDialog
          tenantId={tenantId}
          current={data.monthly_tokens}
          onClose={() => setEditing(false)}
          onFailed={failed}
          onSaved={(next) => {
            void mutate(next, { revalidate: false })
            setEditing(false)
            toast.success(t('admin.org.aiBudget.saved', 'AI tokens changed'))
          }}
        />
      )}
      <ConfirmDialog
        open={removing}
        onOpenChange={setRemoving}
        title={t('admin.org.aiBudget.removeTitle', 'Use the default number of AI tokens?')}
        desc={t(
          'admin.org.aiBudget.removeDesc',
          "The organization's own number is removed; tokens used this month still count."
        )}
        confirmText={useDefault}
        handleConfirm={remove}
      />
    </Card>
  )
}

function BudgetDialog({
  tenantId,
  current,
  onClose,
  onFailed,
  onSaved,
}: {
  tenantId: string
  current: number
  onClose: () => void
  onFailed: (e: unknown) => void
  onSaved: (next: AIBudget) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [value, setValue] = useState(String(current))
  const [busy, setBusy] = useState(false)
  // An empty field is not "no limit": that has to be typed.
  const invalid = !/^\d+$/.test(value.trim()) || Number(value) > MOST

  const save = async () => {
    setBusy(true)
    try {
      onSaved(await saveAIBudget(tenantId, Number(value)))
    } catch (e) {
      onFailed(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('admin.org.aiBudget.dialogTitle', 'AI tokens for this organization')}
          </DialogTitle>
          <DialogDescription>
            {t('admin.org.aiBudget.dialogDesc', 'Holds from the next AI call on.')}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-2">
            <Label htmlFor={id}>{t('admin.org.aiBudget.field', 'Tokens each month')}</Label>
            <Input
              id={id}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              inputMode="numeric"
              aria-invalid={invalid}
              aria-describedby={`${id}-hint`}
            />
            <p id={`${id}-hint`} className="text-cap text-muted-foreground">
              {t('admin.org.aiBudget.hint', '0 means no limit.')}
            </p>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>
            {t('limits.console.cancel', 'Cancel')}
          </Button>
          <Button onClick={() => void save()} disabled={invalid || busy}>
            {busy && <Loader2 className="me-1.5 size-4 animate-spin" />}
            {t('limits.console.save', 'Save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
