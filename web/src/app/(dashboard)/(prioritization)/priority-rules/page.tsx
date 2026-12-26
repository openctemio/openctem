'use client'

import Link from '@/components/link'
import { Scale } from 'lucide-react'
import { useHasPermission } from '@/lib/permissions'

import { useCallback, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import useSWR from 'swr'
import { Main } from '@/components/layout'
import {
  PageHeader,
  PageStack,
  DataTable,
  DataTableColumnHeader,
  DataTableRowActions,
  StackedCell,
} from '@/features/shared'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Badge } from '@/components/ui/badge'
import { ChipList } from '@/features/assets/components/service-cells'
import { Switch } from '@/components/ui/switch'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useDiscardPrompt } from '@/features/shared/components/forms/leave-guard'
import { confirmName } from '@/lib/confirm-name'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Plus, Pencil, Trash2, Info, X, FlaskConical, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { get, post, put, del } from '@/lib/api/client'
import { Can, Permission } from '@/lib/permissions'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import type { PriorityClass } from '@/features/findings/types/finding.types'
import { DryRunDialog, type DryRunRule } from './dry-run-dialog'
import { RuleSuggestions } from '@/features/shared/components/rule-suggestions'
import { useTranslation } from '@/context/i18n-provider'
import { nameOrUntitled } from '@/lib/display-name'
import {
  FIELD_CONFIG,
  describeCondition,
  emptyConditionFor,
  fieldLabel,
  operatorLabel,
  operatorsFor,
  optionLabel,
  type Condition,
  type FieldKey,
  type Operator,
} from '@/features/priority-rules/lib/conditions'

interface PriorityRule {
  id: string
  name: string
  description?: string
  priority_class: PriorityClass
  conditions: Condition[]
  is_active: boolean
  evaluation_order: number
  created_at: string
  updated_at: string
}

interface ListResponse {
  data?: PriorityRule[]
}

const PRIORITY_CLASSES: PriorityClass[] = ['P0', 'P1', 'P2', 'P3']

/** A suggested rule (always P0: a lower class could lower a finding). */
interface PrioritySuggestion {
  priority_class: PriorityClass
  conditions: Condition[]
}

interface FormState {
  name: string
  description: string
  priority_class: PriorityClass
  evaluation_order: string
  is_active: boolean
  conditions: Condition[]
}

const emptyForm: FormState = {
  name: '',
  description: '',
  priority_class: 'P1',
  evaluation_order: '50',
  is_active: true,
  conditions: [],
}

/** Conditions as the form saves them, to compare a draft with the saved rule. */
const plain = (conditions: Condition[] | undefined) =>
  (conditions ?? []).map(({ field, operator, value }) => ({ field, operator, value }))

export default function PriorityRulesPage() {
  const { t, locale } = useTranslation()
  const mayRiskScoring = useHasPermission(Permission.TeamUpdate)
  // Risk scoring is always on: only the permission decides.
  const canSeeRiskScoring = mayRiskScoring
  const { data, error, mutate, isLoading } = useSWR<ListResponse>(
    '/api/v1/priority-rules',
    (url: string) => get<ListResponse>(url)
  )

  const rules: PriorityRule[] = useMemo(() => {
    const list = data?.data ?? []
    return [...list].sort((a, b) => b.evaluation_order - a.evaluation_order)
  }, [data])

  const [isDialogOpen, setIsDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<PriorityRule | null>(null)
  const [deletingRule, setDeletingRule] = useState<PriorityRule | null>(null)
  // Switching a rule on reprioritizes findings across the organization: ask first.
  const [activatingRule, setActivatingRule] = useState<PriorityRule | null>(null)
  const [form, setForm] = useState<FormState>(emptyForm)
  /** The form as it was opened: closing with anything else in it asks first. */
  const [opened, setOpened] = useState<FormState>(emptyForm)
  const close = useDiscardPrompt(
    () => JSON.stringify(form) !== JSON.stringify(opened),
    () => setIsDialogOpen(false)
  )
  const [attempted, setAttempted] = useState(false)
  const [isSaving, setIsSaving] = useState(false)
  const [dryRunRule, setDryRunRule] = useState<DryRunRule | null>(null)
  // The preview a rule goes through before it is saved in force.
  const [savePreview, setSavePreview] = useState<DryRunRule | null>(null)

  function openCreate() {
    setEditingRule(null)
    setForm(emptyForm)
    setOpened(emptyForm)
    setAttempted(false)
    setIsDialogOpen(true)
  }

  function openEdit(rule: PriorityRule) {
    setEditingRule(rule)
    const saved: FormState = {
      name: rule.name,
      description: rule.description ?? '',
      priority_class: rule.priority_class,
      evaluation_order: String(rule.evaluation_order),
      is_active: rule.is_active,
      conditions: (rule.conditions ?? []).map((c) => ({ ...c })),
    }
    setForm(saved)
    setOpened(saved)
    setAttempted(false)
    setIsDialogOpen(true)
  }

  function addCondition() {
    setForm((prev) => ({
      ...prev,
      conditions: [...prev.conditions, emptyConditionFor('is_in_kev')],
    }))
  }

  function removeCondition(idx: number) {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.filter((_, i) => i !== idx),
    }))
  }

  function updateCondition(idx: number, patch: Partial<Condition>) {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) => (i === idx ? { ...c, ...patch } : c)),
    }))
  }

  function changeConditionField(idx: number, field: FieldKey) {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) => (i === idx ? emptyConditionFor(field) : c)),
    }))
  }

  function changeConditionOperator(idx: number, operator: Operator) {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) => {
        if (i !== idx) return c
        // Reset value if switching to/from "in"
        if (operator === 'in') {
          return { ...c, operator, value: Array.isArray(c.value) ? c.value : [] }
        }
        if (c.operator === 'in') {
          return { ...c, operator, value: '' }
        }
        return { ...c, operator }
      }),
    }))
  }

  // useCallback so the columns memo can depend on it; mutate is stable (SWR).
  const toggleActive = useCallback(
    async (rule: PriorityRule, nextActive: boolean) => {
      try {
        await put(`/api/v1/priority-rules/${rule.id}`, {
          name: rule.name,
          description: rule.description ?? '',
          priority_class: rule.priority_class,
          conditions: rule.conditions,
          evaluation_order: rule.evaluation_order,
          is_active: nextActive,
        })
        await mutate()
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : t('prioritization.rules.toast.failedToggle', 'Failed to update rule')
        toast.error(message)
      }
    },
    [mutate, t]
  )

  /**
   * Saves the form. A rule that would be in force is not saved at once, new or
   * edited: the form is a draft and the preview of what it changes opens first
   * (`decided` is the choice made there). Only an edit that moves no finding,
   * a name or a description, is saved directly.
   */
  async function handleSave(decided?: { active: boolean }) {
    // The button stays enabled: the missing field says so, under itself.
    const nameMissing = !form.name.trim()
    const conditionsMissing = form.conditions.length === 0
    setAttempted(true)
    if (nameMissing || conditionsMissing) {
      requestAnimationFrame(() =>
        document
          .querySelector<HTMLElement>('[aria-invalid="true"], [data-conditions-missing="true"]')
          ?.focus()
      )
      return
    }

    const orderNum = Number(form.evaluation_order)
    if (!Number.isFinite(orderNum)) {
      toast.error(t('prioritization.rules.toast.orderNumber', 'Rule order must be a number'))
      return
    }

    // Normalize conditions
    const normalizedConditions: Condition[] = []
    for (const c of form.conditions) {
      const cfg = FIELD_CONFIG[c.field]
      if (!cfg) {
        toast.error(
          t(
            'prioritization.rules.toast.unknownField',
            'Unknown condition field "{field}". Remove it before saving.',
            { field: c.field }
          )
        )
        return
      }
      const type = cfg.type
      let value: unknown = c.value
      if (type === 'bool') {
        value = Boolean(c.value)
      } else if (type === 'float') {
        const n = typeof c.value === 'number' ? c.value : Number(c.value)
        if (!Number.isFinite(n)) {
          toast.error(
            t('prioritization.rules.toast.invalidNumber', 'Invalid number for {field}', {
              field: fieldLabel(c.field, t),
            })
          )
          return
        }
        value = n
      } else if (c.operator === 'in') {
        if (typeof c.value === 'string') {
          value = c.value
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        } else if (!Array.isArray(c.value)) {
          value = []
        }
      } else {
        value = String(c.value ?? '')
      }
      normalizedConditions.push({ field: c.field, operator: c.operator, value })
    }

    const active = decided ? decided.active : form.is_active
    const moves =
      !editingRule?.is_active ||
      form.priority_class !== editingRule.priority_class ||
      orderNum !== editingRule.evaluation_order ||
      JSON.stringify(normalizedConditions) !== JSON.stringify(plain(editingRule.conditions))
    if (active && moves && !decided) {
      // In force it re-prioritizes matching findings at once: show what it
      // would change before anything is saved.
      setSavePreview({
        name: form.name,
        priority_class: form.priority_class,
        conditions: normalizedConditions,
        ...(editingRule && { rule_id: editingRule.id, evaluation_order: orderNum }),
      })
      return
    }

    const payload: Record<string, unknown> = {
      name: form.name.trim(),
      description: form.description.trim(),
      priority_class: form.priority_class,
      conditions: normalizedConditions,
      evaluation_order: orderNum,
      is_active: active,
    }

    setIsSaving(true)
    try {
      if (editingRule) {
        await put(`/api/v1/priority-rules/${editingRule.id}`, payload)
        toast.success(t('prioritization.rules.toast.updated', 'Priority rule updated'))
      } else {
        await post('/api/v1/priority-rules', payload)
        toast.success(t('prioritization.rules.toast.created', 'Priority rule created'))
      }
      setSavePreview(null)
      setIsDialogOpen(false)
      setEditingRule(null)
      setForm(emptyForm)
      await mutate()
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : t('prioritization.rules.toast.failedSave', 'Failed to save priority rule')
      toast.error(message)
    } finally {
      setIsSaving(false)
    }
  }

  async function handleDelete() {
    if (!deletingRule) return
    try {
      await del(`/api/v1/priority-rules/${deletingRule.id}`)
      toast.success(t('prioritization.rules.toast.deleted', 'Priority rule deleted'))
      setDeletingRule(null)
      await mutate()
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : t('prioritization.rules.toast.failedDelete', 'Failed to delete priority rule')
      toast.error(message)
    }
  }

  const columns = useMemo<ColumnDef<PriorityRule>[]>(
    () => [
      {
        accessorKey: 'name',
        meta: { kind: 'name' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('prioritization.rules.col.name', 'Name')}
          />
        ),
        cell: ({ row }) => (
          <StackedCell
            primary={row.original.name}
            secondary={row.original.description}
            fallback={t('prioritization.rules.untitled', 'Untitled rule')}
          />
        ),
      },
      {
        accessorKey: 'priority_class',
        meta: { kind: 'priority' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('prioritization.rules.col.target', 'Target class')}
          />
        ),
        cell: ({ row }) => (
          <PriorityClassBadge priorityClass={row.original.priority_class} showTooltip={false} />
        ),
      },
      {
        id: 'conditions',
        meta: { kind: 'tags' },
        header: t('prioritization.rules.col.conditions', 'Conditions'),
        enableSorting: false,
        cell: ({ row }) => {
          const conditions = row.original.conditions ?? []
          if (conditions.length === 0)
            return (
              <span className="text-xs text-destructive">
                {t('prioritization.rules.noConditions', 'No conditions: add one before enabling')}
              </span>
            )
          return (
            <ChipList
              label={t('prioritization.rules.conditionsLabel', 'conditions')}
              items={conditions.map((c, i) => {
                const text = describeCondition(c, t, locale)
                return { key: `${i}`, text, node: <Badge variant="outline">{text}</Badge> }
              })}
            />
          )
        },
      },
      {
        accessorKey: 'evaluation_order',
        meta: { kind: 'number' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('prioritization.rules.col.order', 'Rule order')}
          />
        ),
        cell: ({ row }) => <span className="tabular-nums">{row.original.evaluation_order}</span>,
      },
      {
        id: 'active',
        meta: { kind: 'status-edit' },
        header: t('prioritization.rules.col.active', 'Active'),
        enableSorting: false,
        cell: ({ row }) => (
          <Switch
            aria-label={t('prioritization.rules.activeAria', '{name} active', {
              name: nameOrUntitled(
                row.original.name,
                t,
                t('prioritization.rules.untitled', 'Untitled rule')
              ),
            })}
            // A rule with no condition cannot be switched on: the row already says
            // why, and the switch does not offer what would be refused.
            disabled={!row.original.is_active && (row.original.conditions ?? []).length === 0}
            title={
              !row.original.is_active && (row.original.conditions ?? []).length === 0
                ? t('prioritization.rules.addConditionFirst', 'Add a condition first')
                : undefined
            }
            checked={row.original.is_active}
            onCheckedChange={(checked) =>
              checked ? setActivatingRule(row.original) : void toggleActive(row.original, false)
            }
          />
        ),
      },
      {
        id: 'actions',
        meta: { kind: 'actions' },
        header: '',
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => {
          const rule = row.original
          return (
            <Can permission={Permission.PriorityRulesWrite}>
              <DataTableRowActions
                title={nameOrUntitled(
                  rule.name,
                  t,
                  t('prioritization.rules.untitled', 'Untitled rule')
                )}
                label={t('common.rowActions.actionsFor', 'Actions for {name}', { name: rule.name })}
                actions={[
                  {
                    label: t('prioritization.rules.action.edit', 'Edit'),
                    icon: Pencil,
                    onClick: () => openEdit(rule),
                  },
                  {
                    label: t('prioritization.rules.action.dryRun', 'Test run'),
                    icon: FlaskConical,
                    onClick: () =>
                      setDryRunRule({
                        name: rule.name,
                        priority_class: rule.priority_class,
                        conditions: rule.conditions,
                      }),
                  },
                  {
                    label: t('confirm.delete', 'Delete'),
                    icon: Trash2,
                    destructive: true,
                    separatorBefore: true,
                    onClick: () => setDeletingRule(rule),
                  },
                ]}
              />
            </Can>
          )
        },
      },
    ],
    [toggleActive, t, locale]
  )

  function renderValueInput(c: Condition, idx: number) {
    const cfg = FIELD_CONFIG[c.field]
    const valueAria = t('prioritization.rules.cond.value', 'Value')
    if (cfg.type === 'bool') {
      return (
        <Select
          value={String(Boolean(c.value))}
          onValueChange={(v) => updateCondition(idx, { value: v === 'true' })}
        >
          <SelectTrigger aria-label={valueAria}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="true">{t('prioritization.rules.value.true', 'True')}</SelectItem>
            <SelectItem value="false">{t('prioritization.rules.value.false', 'False')}</SelectItem>
          </SelectContent>
        </Select>
      )
    }

    if (cfg.type === 'float') {
      return (
        <Input
          type="number"
          step="0.01"
          value={typeof c.value === 'number' || typeof c.value === 'string' ? String(c.value) : ''}
          onChange={(e) => updateCondition(idx, { value: e.target.value })}
          placeholder="0.0"
          aria-label={valueAria}
        />
      )
    }

    // string
    if (c.operator === 'in') {
      const arr = Array.isArray(c.value)
        ? c.value.join(', ')
        : typeof c.value === 'string'
          ? c.value
          : ''
      return (
        <Input
          value={arr}
          onChange={(e) => updateCondition(idx, { value: e.target.value })}
          placeholder={t('prioritization.rules.valuePlaceholder', 'critical, high')}
          aria-label={valueAria}
        />
      )
    }

    if (cfg.options) {
      return (
        <Select
          value={typeof c.value === 'string' ? c.value : ''}
          onValueChange={(v) => updateCondition(idx, { value: v })}
        >
          <SelectTrigger aria-label={valueAria}>
            <SelectValue placeholder={t('prioritization.rules.value.select', 'Select')} />
          </SelectTrigger>
          <SelectContent>
            {cfg.options.map((opt) => (
              <SelectItem key={opt} value={opt}>
                {optionLabel(c.field, opt, t)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )
    }

    return (
      <Input
        value={typeof c.value === 'string' ? c.value : ''}
        onChange={(e) => updateCondition(idx, { value: e.target.value })}
        aria-label={valueAria}
      />
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('prioritization.rules.title', 'Priority rules')}
          description={t(
            'prioritization.rules.description',
            'Define rules that override the calculated finding priority based on conditions.'
          )}
        >
          {/* The other lever: how the underlying risk score is weighted. */}
          {canSeeRiskScoring && (
            <Button variant="outline" size="sm" asChild>
              <Link href="/settings/risk-scoring">
                <Scale className="h-4 w-4" />
                {t('prioritization.rules.tune', 'Tune risk scoring')}
              </Link>
            </Button>
          )}
          <Can permission={Permission.PriorityRulesWrite}>
            <Button size="sm" onClick={openCreate}>
              <Plus className="h-4 w-4" />
              {t('prioritization.rules.create', 'Create rule')}
            </Button>
          </Can>
        </PageHeader>

        {isLoading ? (
          <div className="space-y-2">
            <Skeleton className="h-9 w-full max-w-sm" />
            <Skeleton className="h-64 w-full rounded-md" />
          </div>
        ) : (
          <DataTable
            columns={columns}
            data={rules}
            error={error}
            onRetry={() => void mutate()}
            errorTitle={t('prioritization.rules.errorTitle', 'priority rules')}
            searchPlaceholder={t('prioritization.rules.search', 'Search rules…')}
            emptyMessage={t('prioritization.rules.empty.title', 'No priority rules yet')}
            emptyDescription={t(
              'prioritization.rules.empty.desc',
              'Create a rule to override the calculated priority.'
            )}
          />
        )}

        {/* How evaluation works: after the rules, so they come first. */}
        <Alert>
          <Info className="h-4 w-4" />
          <AlertTitle>{t('prioritization.rules.how.title', 'How evaluation works')}</AlertTitle>
          <AlertDescription>
            {t(
              'prioritization.rules.how.body',
              "Rules run from the highest order number down. The first active rule whose conditions all match sets the finding's priority. Inactive rules are skipped."
            )}
          </AlertDescription>
        </Alert>
      </PageStack>

      <Dialog open={isDialogOpen} onOpenChange={(open) => !open && close.requestClose()}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>
              {editingRule
                ? t('prioritization.rules.dialog.editTitle', 'Edit priority rule')
                : t('prioritization.rules.dialog.createTitle', 'Create priority rule')}
            </DialogTitle>
            <DialogDescription>
              {t(
                'prioritization.rules.dialog.description',
                'Define conditions that will override the calculated finding priority.'
              )}
            </DialogDescription>
          </DialogHeader>

          <DialogBody>
            <div className="grid gap-4 py-4">
              {/* A new rule may start from a suggestion; Use fills the class
                  and the conditions, saving it still shows what it changes. */}
              <RuleSuggestions<PrioritySuggestion>
                kind="priority"
                enabled={isDialogOpen && !editingRule}
                onUse={(sg, text) =>
                  setForm((prev) => ({
                    ...prev,
                    name: text.slice(0, 200),
                    priority_class: sg.rule.priority_class,
                    conditions: sg.rule.conditions.map((c) => ({ ...c })),
                  }))
                }
              />
              <div className="grid gap-2">
                <Label htmlFor="name">{t('prioritization.rules.form.name', 'Name *')}</Label>
                <Input
                  id="name"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder={t(
                    'prioritization.rules.form.namePlaceholder',
                    'e.g., Known exploited on a crown jewel: highest priority'
                  )}
                  {...fieldErrorProps(
                    'name',
                    attempted && !form.name.trim()
                      ? t('prioritization.rules.toast.nameRequired', 'Name is required')
                      : null
                  ).control}
                />
                <FieldError
                  id="name-error"
                  error={
                    attempted && !form.name.trim()
                      ? t('prioritization.rules.toast.nameRequired', 'Name is required')
                      : null
                  }
                />
              </div>

              <div className="grid gap-2">
                <Label htmlFor="description">
                  {t('prioritization.rules.form.description', 'Description')}
                </Label>
                <Textarea
                  id="description"
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder={t(
                    'prioritization.rules.form.descriptionPlaceholder',
                    'Explain when and why this rule applies'
                  )}
                  rows={2}
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="grid gap-2">
                  <Label htmlFor="priority_class">
                    {t('prioritization.rules.form.target', 'Set priority to')}
                  </Label>
                  <Select
                    value={form.priority_class}
                    onValueChange={(value) =>
                      setForm({ ...form, priority_class: value as PriorityClass })
                    }
                  >
                    <SelectTrigger id="priority_class">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PRIORITY_CLASSES.map((pc) => (
                        <SelectItem key={pc} value={pc}>
                          {pc}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="evaluation_order">
                    {t('prioritization.rules.form.order', 'Rule order')}
                  </Label>
                  <Input
                    id="evaluation_order"
                    type="number"
                    value={form.evaluation_order}
                    onChange={(e) => setForm({ ...form, evaluation_order: e.target.value })}
                    placeholder="50"
                  />
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="is_active">
                    {t('prioritization.rules.form.active', 'Active')}
                  </Label>
                  <div className="flex h-9 items-center">
                    <Switch
                      id="is_active"
                      checked={form.is_active}
                      onCheckedChange={(checked) => setForm({ ...form, is_active: checked })}
                    />
                  </div>
                </div>
              </div>

              <div className="grid gap-2 rounded-md border p-3">
                <div className="flex items-center justify-between">
                  <Label className="text-sm font-semibold">
                    {t('prioritization.rules.form.conditions', 'Conditions')}
                  </Label>
                  <Button type="button" variant="outline" size="sm" onClick={addCondition}>
                    <Plus className="me-1 h-3 w-3" />
                    {t('prioritization.rules.form.addCondition', 'Add condition')}
                  </Button>
                </div>
                {form.conditions.length === 0 ? (
                  <p
                    className={cn(
                      'text-xs',
                      attempted ? 'font-medium text-destructive' : 'text-muted-foreground'
                    )}
                    role={attempted ? 'alert' : undefined}
                    data-conditions-missing={attempted ? 'true' : undefined}
                    tabIndex={attempted ? -1 : undefined}
                  >
                    {t(
                      'prioritization.rules.form.conditionsHelp',
                      'Add at least one condition. A rule applies only to findings that match all of its conditions.'
                    )}
                  </p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {form.conditions.map((c, idx) => {
                      const cfg = FIELD_CONFIG[c.field]
                      // A rule persisted with a field this UI build doesn't know
                      // (backend version drift / renamed field) would otherwise
                      // crash the whole dialog on `.type`. Render a removable
                      // placeholder so the rest of the rule stays editable.
                      if (!cfg) {
                        return (
                          <div
                            key={idx}
                            className="flex items-center justify-between gap-2 rounded-md border border-dashed p-2"
                          >
                            <span className="text-muted-foreground text-xs">
                              {t(
                                'prioritization.rules.cond.unknown',
                                'Unknown condition field {field}. Remove it to edit this rule.',
                                { field: c.field }
                              )}
                            </span>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"

                              aria-label={t(
                                'prioritization.rules.cond.removeUnknown',
                                'Remove unknown condition'
                              )}
                              onClick={() => removeCondition(idx)}
                            >
                              <X className="h-4 w-4" />
                            </Button>
                          </div>
                        )
                      }
                      const type = cfg.type
                      const ops = operatorsFor(type)
                      return (
                        <div
                          key={idx}
                          className="grid grid-cols-[1fr_120px_1fr_auto] gap-2 items-start"
                        >
                          <Select
                            value={c.field}
                            onValueChange={(v) => changeConditionField(idx, v as FieldKey)}
                          >
                            <SelectTrigger
                              aria-label={t('prioritization.rules.cond.field', 'Condition field')}
                            >
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {(Object.keys(FIELD_CONFIG) as FieldKey[]).map((k) => (
                                <SelectItem key={k} value={k}>
                                  {fieldLabel(k, t)}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          <Select
                            value={c.operator}
                            onValueChange={(v) => changeConditionOperator(idx, v as Operator)}
                          >
                            <SelectTrigger
                              aria-label={t('prioritization.rules.cond.operator', 'Operator')}
                            >
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {ops.map((op) => (
                                <SelectItem key={op} value={op}>
                                  {operatorLabel(op, t)}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          {renderValueInput(c, idx)}
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"

                            aria-label={t('prioritization.rules.cond.remove', 'Remove condition')}
                            onClick={() => removeCondition(idx)}
                          >
                            <X className="h-4 w-4" />
                          </Button>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>
          </DialogBody>

          <DialogFooter>
            <Button variant="outline" onClick={() => setIsDialogOpen(false)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            {form.conditions.length > 0 && (
              <Button
                variant="outline"
                onClick={() =>
                  setDryRunRule({
                    name: form.name,
                    priority_class: form.priority_class,
                    conditions: form.conditions,
                    ...(editingRule && {
                      rule_id: editingRule.id,
                      evaluation_order: Number(form.evaluation_order) || 0,
                    }),
                  })
                }
              >
                <FlaskConical className="me-1 h-4 w-4" />
                {t('prioritization.rules.action.dryRun', 'Test run')}
              </Button>
            )}
            <Button onClick={() => void handleSave()} disabled={isSaving}>
              {isSaving && <Loader2 className="h-4 w-4 animate-spin" />}
              {editingRule
                ? t('prioritization.rules.form.update', 'Update')
                : t('prioritization.rules.form.create', 'Create')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {close.prompt}

      <DryRunDialog
        open={!!dryRunRule}
        onOpenChange={(open) => !open && setDryRunRule(null)}
        rule={dryRunRule}
      />

      <DryRunDialog
        open={!!savePreview}
        onOpenChange={(open) => !open && setSavePreview(null)}
        rule={savePreview}
        decision={{
          saving: isSaving,
          kind: !editingRule ? 'create' : editingRule.is_active ? 'edit' : 'activate',
          onSaveInactive: editingRule?.is_active
            ? undefined
            : () => void handleSave({ active: false }),
          onCreateActive: () => void handleSave({ active: true }),
        }}
      />

      <ConfirmDialog
        open={!!activatingRule}
        onOpenChange={(open) => !open && setActivatingRule(null)}
        title={t('confirm.priorityRule.activateTitle', undefined, {
          name: nameOrUntitled(
            activatingRule?.name,
            t,
            t('prioritization.rules.untitled', 'Untitled rule')
          ),
        })}
        desc={t('confirm.priorityRule.activateDesc')}
        confirmText={t('confirm.priorityRule.activateBtn')}
        handleConfirm={async () => {
          const rule = activatingRule
          setActivatingRule(null)
          if (rule) await toggleActive(rule, true)
        }}
      />

      <ConfirmDialog
        open={!!deletingRule}
        onOpenChange={(open) => !open && setDeletingRule(null)}
        title={t('confirm.priorityRule.deleteTitle', 'Delete the priority rule "{name}"?', {
          name: deletingRule?.name ?? '',
        })}
        desc={t(
          'confirm.priorityRule.deleteDesc',
          'Findings it matched are no longer prioritized by it; the other rules still apply. This cannot be undone.'
        )}
        confirmText={t('confirm.priorityRule.deleteBtn')}
        destructive
        typeToConfirm={deletingRule ? confirmName(deletingRule.name, deletingRule.id) : undefined}
        handleConfirm={() => void handleDelete()}
      />
    </Main>
  )
}
