'use client'

import { useMemo, useRef, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import useSWR from 'swr'
import { Main } from '@/components/layout'
import {
  PageHeader,
  PageStack,
  DataTable,
  DataTableColumnHeader,
  EmptyState,
} from '@/features/shared'
import { Button } from '@/components/ui/button'
import { ActionMenu } from '@/components/ui/action-menu'
import { Badge } from '@/components/ui/badge'
import { HintText } from '@/components/ui/hint-text'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { confirmName } from '@/lib/confirm-name'
import { Skeleton } from '@/components/ui/skeleton'
import { Plus, Trash2, FlaskConical, Link2, MoreHorizontal, ShieldCheck } from 'lucide-react'
import { get, post, del } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Can, Permission } from '@/lib/permissions'
import { toast } from 'sonner'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { LinkAssetsDialog } from '@/features/controls/components/link-assets-dialog'
import { LinkFindingsDialog } from '@/features/controls/components/link-findings-dialog'
import {
  CONTROL_TYPES,
  MAX_REDUCTION_PERCENT,
  MIN_REDUCTION_PERCENT,
  TEST_RESULTS,
  factorToPercent,
  humanizeControlValue,
  isValidReductionPercent,
  percentToFactor,
  type ControlStatus,
  type ControlType,
  type TestResult,
} from '@/features/controls/vocabulary'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateSafe } from '@/lib/format-date'
import { EmptyCell } from '@/features/shared/components/empty-cell'

interface CompensatingControl {
  id: string
  name: string
  description: string
  control_type: ControlType
  status: ControlStatus
  reduction_factor: number
  last_tested_at: string | null
  test_result: TestResult | null
  created_at: string
  updated_at: string
}

interface PaginatedResponse {
  data: CompensatingControl[]
  total: number
  page: number
  per_page: number
}

// Theme tokens only: the problem states (expired, a failed test) are the only
// ones coloured; the rest read as neutral status.
const statusVariant: Record<string, { variant: 'secondary' | 'outline'; className?: string }> = {
  active: { variant: 'secondary' },
  inactive: { variant: 'outline', className: 'text-muted-foreground' },
  expired: { variant: 'outline', className: 'text-destructive' },
  untested: { variant: 'outline', className: 'text-muted-foreground' },
}

const testResultVariant: Record<string, { variant: 'secondary' | 'outline'; className?: string }> =
  {
    pass: { variant: 'secondary' },
    fail: { variant: 'outline', className: 'text-destructive' },
    partial: { variant: 'outline' },
  }

export default function CompensatingControlsPage() {
  const { t } = useTranslation()
  const capDetail = t(
    'validation.controls.capDetail',
    'From 25 percent, findings on the linked assets rank one level lower; known exploited ones stay at P1 or above. The risk score of those assets drops by up to this percentage, 75 at most.'
  )
  const {
    data: response,
    isLoading,
    error,
    mutate,
  } = useSWR<PaginatedResponse>('/api/v1/compensating-controls?per_page=100', get, {
    revalidateOnFocus: false,
  })

  const controls = response?.data ?? []

  const [isCreateOpen, setIsCreateOpen] = useState(false)
  const [testControlId, setTestControlId] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<TestResult>('pass')
  const [deleteControl, setDeleteControl] = useState<CompensatingControl | null>(null)
  const [linkControl, setLinkControl] = useState<CompensatingControl | null>(null)
  const [linkFindingsControl, setLinkFindingsControl] = useState<CompensatingControl | null>(null)
  const [isCreating, setIsCreating] = useState(false)
  const [fieldErrors, setFieldErrors] = useState<{ name?: string; reduction?: string }>({})
  const formRef = useRef<HTMLDivElement>(null)
  const [formData, setFormData] = useState({
    name: '',
    description: '',
    control_type: 'runtime' as ControlType,
    // Percent as the operator types it; converted to the 0-1 fraction the API
    // stores at the boundary in handleCreate.
    reduction_percent: '20',
  })

  const resetForm = () => {
    setFieldErrors({})
    setFormData({
      name: '',
      description: '',
      control_type: 'runtime',
      reduction_percent: '20',
    })
  }

  const handleCreate = async () => {
    // What is wrong shows under the field and focus moves there (the console's
    // one form-error pattern), not in a toast.
    const errors: { name?: string; reduction?: string } = {}
    if (!formData.name.trim())
      errors.name = t('validation.controls.nameRequired', 'Enter a control name.')
    const percent = Number(formData.reduction_percent)
    if (!isValidReductionPercent(percent))
      errors.reduction = t(
        'validation.controls.reductionRange',
        'Reduction must be between 1% and 100%. A 0% control would have no effect.'
      )
    setFieldErrors(errors)
    if (errors.name || errors.reduction) {
      focusFirstInvalid(formRef.current)
      return
    }
    setIsCreating(true)
    try {
      await post('/api/v1/compensating-controls', {
        name: formData.name.trim(),
        description: formData.description,
        control_type: formData.control_type,
        // The API takes a fraction (DECIMAL(3,2), CHECK 0..1), not a percent.
        reduction_factor: percentToFactor(percent),
      })
      await mutate()
      toast.success(
        t(
          'validation.controls.created',
          'Compensating control created. Link assets to make it reduce their priority.'
        )
      )
      setIsCreateOpen(false)
      resetForm()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('validation.controls.createFailed', 'Could not create control'))
      )
    } finally {
      setIsCreating(false)
    }
  }

  const handleRecordTest = async () => {
    if (!testControlId) return
    try {
      // POST, not PATCH — the route is registered as POST /{id}/test and a
      // PATCH returned 405, so recording a test never worked.
      await post(`/api/v1/compensating-controls/${testControlId}/test`, {
        test_result: testResult,
      })
      await mutate()
      toast.success(
        testResult === 'fail'
          ? t(
              'validation.controls.testRecordedFail',
              'Test result recorded. A failed control is deactivated and stops reducing priority.'
            )
          : t('validation.controls.testRecorded', 'Test result recorded')
      )
      setTestControlId(null)
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('validation.controls.recordFailed', 'Could not record test result')
        )
      )
    }
  }

  const handleDelete = async () => {
    if (!deleteControl) return
    try {
      await del(`/api/v1/compensating-controls/${deleteControl.id}`)
      await mutate()
      toast.success(t('validation.controls.deleted', 'Control deleted'))
      setDeleteControl(null)
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('validation.controls.deleteFailed', 'Could not delete control'))
      )
    }
  }

  const columns = useMemo<ColumnDef<CompensatingControl>[]>(
    () => [
      {
        accessorKey: 'name',
        meta: { kind: 'name' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.name', 'Name')}
          />
        ),
        cell: ({ row }) => <p className="truncate font-medium">{row.original.name}</p>,
      },
      {
        accessorKey: 'control_type',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.type', 'Type')}
          />
        ),
        cell: ({ row }) => (
          <Badge variant="outline">
            {t(
              `validation.controls.type.${row.original.control_type}`,
              humanizeControlValue(row.original.control_type)
            )}
          </Badge>
        ),
      },
      {
        accessorKey: 'status',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.status', 'Status')}
          />
        ),
        cell: ({ row }) => {
          const v = statusVariant[row.original.status] ?? { variant: 'outline' as const }
          return (
            <Badge variant={v.variant} className={v.className}>
              {t(
                `validation.controls.status.${row.original.status}`,
                humanizeControlValue(row.original.status)
              )}
            </Badge>
          )
        },
      },
      {
        accessorKey: 'reduction_factor',
        meta: { kind: 'number' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.reduction', 'Stated reduction')}
          />
        ),
        // The API stores a 0-1 fraction; render it as the percent the form
        // accepts. Previously the raw fraction was suffixed with "%", so a
        // stored 0.30 displayed as "0.3%".
        cell: ({ row }) => (
          <span className="text-sm tabular-nums">
            {factorToPercent(row.original.reduction_factor)}%
          </span>
        ),
      },
      {
        accessorKey: 'last_tested_at',
        meta: { kind: 'date' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.lastTested', 'Last tested')}
          />
        ),
        cell: ({ row }) => (
          <span className="text-sm text-muted-foreground">
            {row.original.last_tested_at
              ? formatDateSafe(row.original.last_tested_at)
              : t('validation.controls.never', 'Never')}
          </span>
        ),
      },
      {
        accessorKey: 'test_result',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.controls.col.testResult', 'Test result')}
          />
        ),
        cell: ({ row }) =>
          row.original.test_result ? (
            <Badge
              variant={testResultVariant[row.original.test_result]?.variant ?? 'outline'}
              className={testResultVariant[row.original.test_result]?.className}
            >
              {t(
                `validation.controls.result.${row.original.test_result}`,
                humanizeControlValue(row.original.test_result)
              )}
            </Badge>
          ) : (
            <EmptyCell />
          ),
      },
      {
        id: 'actions',
        meta: { kind: 'actions' },
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => {
          const control = row.original
          return (
            <Can permission={Permission.CompensatingControlsWrite}>
              <div className="flex items-center justify-end gap-1">
                <ActionMenu
                  title={control.name}
                  label={t('common.actionMenu.label', 'Actions for {name}', {
                    name: control.name,
                  })}
                  items={[
                    {
                      id: 'link-assets',
                      label: t('validation.controls.linkAssets', 'Link assets'),
                      icon: Link2,
                      onSelect: () => setLinkControl(control),
                    },
                    {
                      id: 'link-findings',
                      label: t('validation.controls.linkFindings.action', 'Link findings'),
                      icon: Link2,
                      onSelect: () => setLinkFindingsControl(control),
                    },
                    {
                      id: 'test',
                      label: t('validation.controls.test', 'Test'),
                      icon: FlaskConical,
                      onSelect: () => {
                        setTestControlId(control.id)
                        setTestResult('pass')
                      },
                    },
                    {
                      id: 'delete',
                      label: t('validation.controls.deleteAria', 'Delete {name}', {
                        name: control.name,
                      }),
                      icon: Trash2,
                      destructive: true,
                      onSelect: () => setDeleteControl(control),
                    },
                  ]}
                  trigger={
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={t('common.actionMenu.label', 'Actions for {name}', {
                        name: control.name,
                      })}
                    >
                      <MoreHorizontal className="h-4 w-4" aria-hidden />
                    </Button>
                  }
                />
              </div>
            </Can>
          )
        },
      },
    ],
    [t]
  )

  return (
    <>
      <Main>
        <PageStack>
          <PageHeader
            title={t('validation.controls.title', 'Compensating controls')}
            description={t(
              'validation.controls.description',
              'Controls that hold down the priority of findings on the assets they protect.'
            )}
          >
            <Can permission={Permission.CompensatingControlsWrite}>
              <Button size="sm" onClick={() => setIsCreateOpen(true)}>
                <Plus className="h-4 w-4" />
                {t('validation.controls.new', 'New control')}
              </Button>
            </Can>
          </PageHeader>

          {isLoading ? (
            <div className="space-y-2">
              {[1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : controls.length === 0 && !error ? (
            <EmptyState
              icon={ShieldCheck}
              title={t('validation.controls.emptyTitle', 'No compensating controls yet')}
              description={t(
                'validation.controls.emptyDesc',
                'Create a control, then link the assets it protects.'
              )}
            />
          ) : (
            <DataTable
              columns={columns}
              data={controls}
              error={error}
              onRetry={() => void mutate()}
              errorTitle={t('validation.controls.errorTitle', 'controls')}
              searchPlaceholder={t('validation.controls.searchPlaceholder', 'Search controls…')}
            />
          )}
        </PageStack>
      </Main>

      {/* Create Dialog */}
      <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t('validation.controls.createTitle', 'New compensating control')}
            </DialogTitle>
            <DialogDescription>
              {t(
                'validation.controls.createDesc',
                'Add a control that reduces finding risk scores.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div ref={formRef} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="name">{t('validation.controls.field.name', 'Name *')}</Label>
                <Input
                  id="name"
                  value={formData.name}
                  {...fieldErrorProps('name', fieldErrors.name).control}
                  onChange={(e) => {
                    setFormData({ ...formData, name: e.target.value })
                    setFieldErrors((f) => ({ ...f, name: undefined }))
                  }}
                  placeholder={t(
                    'validation.controls.field.namePlaceholder',
                    'e.g., WAF rate limiting'
                  )}
                />
                <FieldError {...fieldErrorProps('name', fieldErrors.name).message} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="description">
                  {t('validation.controls.field.description', 'Description')}
                </Label>
                <Input
                  id="description"
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  placeholder={t(
                    'validation.controls.field.descriptionPlaceholder',
                    'What this control does'
                  )}
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="control_type">
                    {t('validation.controls.field.type', 'Control type')}
                  </Label>
                  <Select
                    value={formData.control_type}
                    onValueChange={(value) =>
                      setFormData({
                        ...formData,
                        control_type: value as ControlType,
                      })
                    }
                  >
                    <SelectTrigger id="control_type">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {/* Driven from the shared vocabulary so the form cannot
                        offer a value the backend rejects. */}
                      {CONTROL_TYPES.map((type) => (
                        <SelectItem key={type.value} value={type.value}>
                          {t(`validation.controls.type.${type.value}`, type.label)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="reduction_percent">
                    {t('validation.controls.field.reduction', 'Risk reduction (%)')}
                  </Label>
                  <Input
                    id="reduction_percent"
                    type="number"
                    min={MIN_REDUCTION_PERCENT}
                    max={MAX_REDUCTION_PERCENT}
                    value={formData.reduction_percent}
                    {...fieldErrorProps('reduction_percent', fieldErrors.reduction).control}
                    onChange={(e) => {
                      setFormData({ ...formData, reduction_percent: e.target.value })
                      setFieldErrors((f) => ({ ...f, reduction: undefined }))
                    }}
                  />
                  <FieldError
                    {...fieldErrorProps('reduction_percent', fieldErrors.reduction).message}
                  />
                </div>
              </div>
              <HintText
                className="text-muted-foreground text-xs"
                hint={capDetail}
                srHint={capDetail}
              >
                {t(
                  'validation.controls.capHint',
                  'Counts once the control is active and its test passed.'
                )}
              </HintText>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIsCreateOpen(false)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleCreate} disabled={isCreating}>
              {isCreating
                ? t('validation.controls.creating', 'Creating…')
                : t('validation.controls.create', 'Create')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Record Test Dialog */}
      <Dialog open={!!testControlId} onOpenChange={(open) => !open && setTestControlId(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('validation.controls.recordTitle', 'Record test result')}</DialogTitle>
            <DialogDescription>
              {t(
                'validation.controls.recordDesc',
                'Record the result of a control effectiveness test.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="test_result">
                  {t('validation.controls.field.testResult', 'Test result')}
                </Label>
                <Select
                  value={testResult}
                  onValueChange={(v) => setTestResult(v as typeof testResult)}
                >
                  <SelectTrigger id="test_result">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {TEST_RESULTS.map((result) => (
                      <SelectItem key={result} value={result}>
                        {t(`validation.controls.result.${result}`, humanizeControlValue(result))}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {testResult === 'fail' && (
                <p className="text-muted-foreground text-xs">
                  {t(
                    'validation.controls.failHint',
                    'Recording a failure deactivates this control. It will stop reducing the priority of findings on its linked assets.'
                  )}
                </p>
              )}
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTestControlId(null)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleRecordTest}>{t('validation.controls.record', 'Record')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Link Assets — the only action that makes a control affect scoring */}
      <LinkAssetsDialog
        control={linkControl}
        onOpenChange={(open) => !open && setLinkControl(null)}
        onLinked={() => {
          void mutate()
        }}
      />

      <LinkFindingsDialog
        control={linkFindingsControl}
        onOpenChange={(open) => !open && setLinkFindingsControl(null)}
        onLinked={() => {
          void mutate()
        }}
      />

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={!!deleteControl}
        onOpenChange={(open) => !open && setDeleteControl(null)}
        title={t('confirm.control.deleteTitle', 'Delete the control "{name}"?', {
          name: deleteControl?.name ?? '',
        })}
        desc={t(
          'confirm.control.deleteDesc',
          'The control and its links to assets are removed, so findings on those assets are no longer held down by it and their priority rises again.'
        )}
        typeToConfirm={
          deleteControl ? confirmName(deleteControl.name, deleteControl.id) : undefined
        }
        confirmText={t('confirm.control.deleteButton', 'Delete control')}
        destructive
        handleConfirm={handleDelete}
      />
    </>
  )
}
