'use client'

/**
 * "Start response": the preview of the remediation work an alert's open
 * findings become, then the start. Two or more owners (or a P0 finding)
 * make a campaign with one task per owner; one owner makes one task. The
 * due date caps every task. Findings already in a task stay there and are
 * counted. An alert has one response: when it exists, the dialog links it.
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Loader2 } from 'lucide-react'
import Link from '@/components/link'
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
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDateOnly } from '@/lib/date-only'
import { DataTable } from '@/features/shared'
import { startResponse, useResponsePlan, useRevalidateEmergingThreats } from '../api'
import {
  plannedDeadline,
  type EmergingThreatDetail,
  type ResponseExisting,
  type ResponsePlanTask,
  type ResponseResult,
} from '../types'

export function ResponseDialog({
  alert,
  open,
  onOpenChange: setOpen,
}: {
  alert: Pick<EmergingThreatDetail, 'id' | 'vuln_id'>
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const revalidate = useRevalidateEmergingThreats()
  const { data: plan, error: loadError, isLoading } = useResponsePlan(alert.id, open)
  // null: the suggested due date of the plan.
  const [dueEdit, setDueEdit] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ResponseResult | null>(null)
  const due = dueEdit ?? plan?.due_date ?? ''
  const columns = useMemo<ColumnDef<ResponsePlanTask>[]>(
    () => [
      {
        id: 'owner',
        enableSorting: false,
        header: t('emergingThreats.response.owner'),
        meta: { kind: 'owner', label: t('emergingThreats.response.owner') },
        cell: ({ row }) =>
          row.original.owner_kind === 'none' ? (
            <span className="text-muted-foreground">{t('emergingThreats.response.noOwner')}</span>
          ) : (
            row.original.owner_name
          ),
      },
      {
        accessorKey: 'findings',
        enableSorting: false,
        header: t('emergingThreats.response.findings'),
        meta: { kind: 'number', label: t('emergingThreats.response.findings') },
      },
      {
        id: 'deadline',
        enableSorting: false,
        header: t('emergingThreats.response.deadline'),
        meta: { kind: 'due', label: t('emergingThreats.response.deadline') },
        cell: ({ row }) => formatDateOnly(plannedDeadline(row.original.sla_deadline, due)),
      },
    ],
    [t, due]
  )
  const today = new Date().toISOString().slice(0, 10)

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      setResult(await startResponse(alert.id, due))
      await revalidate()
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const existing = result?.existing ?? plan?.existing
  const done = !!result || !!existing
  const tasks = plan?.tasks ?? []

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {t('emergingThreats.response.title', undefined, { vulnId: alert.vuln_id })}
          </DialogTitle>
          {plan && !done && tasks.length > 0 && (
            <DialogDescription>
              {plan.mode === 'campaign'
                ? t('emergingThreats.response.campaignPlan', undefined, { n: tasks.length })
                : t('emergingThreats.response.taskPlan')}
            </DialogDescription>
          )}
        </DialogHeader>
        <DialogBody className="space-y-4">
          {isLoading && <Skeleton className="h-24 w-full" />}
          {loadError && (
            <p role="alert" className="text-sm text-destructive">
              {getErrorMessage(loadError)}
            </p>
          )}
          {result && !result.already_existed ? (
            <Created result={result} />
          ) : existing ? (
            <ExistingResponse existing={existing} />
          ) : plan && tasks.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t('emergingThreats.task.nothingToAdd')}
            </p>
          ) : plan ? (
            <>
              <div className="space-y-1">
                <Label htmlFor="et-response-due">{t('emergingThreats.response.due')}</Label>
                <Input
                  id="et-response-due"
                  type="date"
                  className="w-auto"
                  min={today}
                  value={due}
                  onChange={(e) => setDueEdit(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">
                  {t('emergingThreats.response.dueHint')}
                </p>
              </div>
              <DataTable
                columns={columns}
                data={tasks}
                getRowId={(task) => `${task.owner_kind}:${task.owner_id ?? ''}`}
                showSearch={false}
                showColumnToggle={false}
                showPagination={false}
                pageSize={tasks.length || 1}
              />
              {plan.skipped.length > 0 && (
                <p className="text-sm text-muted-foreground">
                  {t('emergingThreats.response.skipped', undefined, { n: plan.skipped.length })}
                </p>
              )}
              {plan.auto_join && (
                <p className="text-sm text-muted-foreground">
                  {t('emergingThreats.response.autoJoin')}
                </p>
              )}
            </>
          ) : null}
        </DialogBody>
        <DialogSubmitError message={error} />
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            {done ? t('emergingThreats.actions.close') : t('emergingThreats.actions.cancel')}
          </Button>
          {!done && plan && tasks.length > 0 && (
            <Button disabled={busy || !due || due < today} onClick={() => void submit()}>
              {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
              {t('emergingThreats.response.confirm', undefined, { n: tasks.length })}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ExistingResponse({ existing }: { existing: ResponseExisting }) {
  const { t } = useTranslation()
  return (
    <p className="text-sm">
      {t('emergingThreats.response.exists')} <ResponseLink existing={existing} />
    </p>
  )
}

function ResponseLink({
  existing,
}: {
  existing: Pick<ResponseExisting, 'campaign_id' | 'task_id'>
}) {
  const { t } = useTranslation()
  if (existing.campaign_id) {
    return (
      <Link href={`/remediation/campaigns/${existing.campaign_id}`} className="underline">
        {t('emergingThreats.response.openCampaign')}
      </Link>
    )
  }
  if (existing.task_id) {
    return (
      <Link href={`/remediation/tasks/${existing.task_id}`} className="underline">
        {t('emergingThreats.response.openTask')}
      </Link>
    )
  }
  return null
}

function Created({ result }: { result: ResponseResult }) {
  const { t } = useTranslation()
  const link = {
    campaign_id: result.campaign_id,
    task_id: result.campaign_id ? undefined : result.tasks[0]?.id,
  }
  return (
    <div className="space-y-2 text-sm">
      <p>
        {result.campaign_id
          ? t('emergingThreats.response.createdCampaign', undefined, { n: result.tasks.length })
          : t('emergingThreats.response.createdTask')}{' '}
        <ResponseLink existing={link} />
      </p>
      {result.failed.length > 0 && (
        <div>
          <p className="text-destructive">{t('emergingThreats.response.failed')}</p>
          <ul className="list-disc pl-5 text-muted-foreground">
            {result.failed.map((f, i) => (
              <li key={i}>
                {f.owner_name || t('emergingThreats.response.noOwner')}: {f.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
