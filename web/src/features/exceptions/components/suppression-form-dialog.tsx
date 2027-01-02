'use client'

import { useEffect, useRef, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import {
  ClosureReasonSelect,
  isClosureReasonOf,
} from '@/features/findings/components/closure-reason-select'

import { RuleSuggestions } from '@/features/shared/components/rule-suggestions'

import { useCreateSuppression, useUpdateSuppression } from '../api/use-suppressions-api'
import { suppressionTypeLabel, type SuppressionRule, type SuppressionType } from '../types'

interface SuppressionFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** When set, the dialog edits this rule; otherwise it creates a new one. */
  rule?: SuppressionRule | null
  /**
   * Starting values for a new rule (e.g. the tool rule a bulk Dismiss found
   * the selected findings share). Ignored when editing.
   */
  defaults?: Partial<Pick<SuppressionRule, 'tool_name' | 'rule_id' | 'suppression_type'>>
  onSuccess?: () => void
}

const TYPE_OPTIONS: SuppressionType[] = ['false_positive', 'accepted_risk', 'wont_fix']

/** A suggested exception: it repeats findings already closed the same way. */
interface SuppressionSuggestion {
  name: string
  suppression_type: SuppressionType
  tool_name: string
  rule_id: string
}

/**
 * The closure reason catalog a rule's reason comes from: false-positive
 * justifications for a false-positive rule, accepted-risk reasons for an
 * accepted-risk or won't-fix rule (the API's rule).
 */
export function reasonStatusOf(type: SuppressionType): 'false_positive' | 'accepted' {
  return type === 'false_positive' ? 'false_positive' : 'accepted'
}

/** Which field a create refusal is about, read from the API's message. */
export function refusedField(message: string): 'reason' | 'description' | 'criteria' | null {
  if (message.includes('cover every finding')) return 'criteria'
  if (message.includes('reason_code')) return 'reason'
  if (/description/i.test(message)) return 'description'
  return null
}

/** Every rule ends: 90 days by default, at most 365 days ahead (API rule). */
export const DEFAULT_RULE_DAYS = 90
export const MAX_RULE_DAYS = 365
const DAY_MS = 24 * 60 * 60 * 1000

/**
 * Why an end date cannot be used (`missing`, `past`, `tooLate`), or null
 * when it is fine. `local` is a datetime-local value.
 */
export function ruleEndProblem(
  local: string,
  now: Date = new Date()
): 'missing' | 'past' | 'tooLate' | null {
  const iso = toRfc3339(local)
  if (!iso) return 'missing'
  const at = new Date(iso).getTime()
  if (at <= now.getTime()) return 'past'
  if (at > now.getTime() + MAX_RULE_DAYS * DAY_MS) return 'tooLate'
  return null
}

/** Convert an <input type="datetime-local"> value to RFC3339, or null if blank. */
function toRfc3339(local: string): string | null {
  if (!local) return null
  const d = new Date(local)
  if (Number.isNaN(d.getTime())) return null
  return d.toISOString()
}

/** Convert an RFC3339 timestamp to a value the datetime-local input accepts. */
function toLocalInput(iso?: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function SuppressionFormDialog({
  open,
  onOpenChange,
  rule,
  defaults,
  onSuccess,
}: SuppressionFormDialogProps) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const canDelete = useHasPermission(Permission.SuppressionsDelete)
  const isEdit = Boolean(rule)
  const formRef = useRef<HTMLDivElement>(null)

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [suppressionType, setSuppressionType] = useState<SuppressionType>('false_positive')
  const [toolName, setToolName] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [pathPattern, setPathPattern] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [reasonCode, setReasonCode] = useState('')
  const [reasonError, setReasonError] = useState<string | null>(null)
  const [descriptionError, setDescriptionError] = useState<string | null>(null)
  const [nameError, setNameError] = useState<string | null>(null)
  // Create was pressed without a rule ID or a path pattern.
  const [criteriaAsked, setCriteriaAsked] = useState(false)
  // The criteria the API refused because they fit every finding.
  const criteria = JSON.stringify([ruleId.trim(), pathPattern.trim()])
  const [refusedCriteria, setRefusedCriteria] = useState<string | null>(null)

  const { trigger: triggerCreate, isMutating: isCreating } = useCreateSuppression()
  const { trigger: triggerUpdate, isMutating: isUpdating } = useUpdateSuppression(rule?.id ?? '')
  const isSubmitting = isCreating || isUpdating

  // Hydrate form when opening (reset for create, prefill for edit).
  useEffect(() => {
    if (!open) return
    setName(rule?.name ?? '')
    setDescription(rule?.description ?? '')
    const start = rule ?? defaults
    setSuppressionType(start?.suppression_type ?? 'false_positive')
    setToolName(start?.tool_name ?? '')
    setRuleId(start?.rule_id ?? '')
    setPathPattern(rule?.path_pattern ?? '')
    setReasonCode('')
    setReasonError(null)
    setDescriptionError(null)
    setNameError(null)
    setCriteriaAsked(false)
    setRefusedCriteria(null)
    setExpiresAt(
      toLocalInput(
        rule?.expires_at ?? new Date(Date.now() + DEFAULT_RULE_DAYS * DAY_MS).toISOString()
      )
    )
    // defaults are read when the dialog opens, not on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, rule])

  // Backend requires at least one of rule_id / path_pattern / asset_id.
  // The console exposes rule_id and path_pattern; require one of them.
  const hasCriteria = ruleId.trim() !== '' || pathPattern.trim() !== ''
  const endProblem = ruleEndProblem(expiresAt)

  // Said once Create was pressed, or as soon as the person has started on the
  // rule (a name or a tool) and still gave nothing to match on.
  const criteriaError =
    !hasCriteria && (criteriaAsked || name.trim() !== '' || toolName.trim() !== '')
      ? t(
          'exceptions.form.criteriaRequired',
          'Provide a rule ID or a path pattern so the exception can match findings.'
        )
      : criteria === refusedCriteria
        ? t(
            'exceptions.form.coversEverything',
            'This would cover every finding. Name a rule ID or a path.'
          )
        : null

  const reasonStatus = reasonStatusOf(suppressionType)
  const changeType = (type: SuppressionType) => {
    setSuppressionType(type)
    // A reason of the other catalog does not apply to the new type.
    if (reasonCode && !isClosureReasonOf(reasonStatusOf(type), reasonCode)) setReasonCode('')
  }

  const handleSubmit = async () => {
    if (isSubmitting) return
    // Validate on submit: the button stays pressable, and one press marks
    // every field that is missing (the name, the reason and the note of a
    // new rule, a rule ID or a path pattern, the end) and moves to the first.
    const noName = name.trim() === ''
    const noReason = !isEdit && reasonCode === ''
    const noNote = !isEdit && description.trim() === ''
    setNameError(noName ? t('exceptions.form.nameRequired', 'Give the exception a name.') : null)
    setReasonError(
      noReason ? t('findings.approvalDialog.reasonRequired', 'Choose a reason.') : null
    )
    setDescriptionError(
      noNote ? t('exceptions.form.descriptionRequired', 'Say why the exception is safe.') : null
    )
    setCriteriaAsked(!hasCriteria)
    if (noName || noReason || noNote || !hasCriteria || endProblem !== null) {
      focusFirstInvalid(formRef.current)
      return
    }
    const expires = toRfc3339(expiresAt)
    try {
      if (isEdit && rule) {
        await triggerUpdate({
          name: name.trim(),
          description: description.trim(),
          rule_id: ruleId.trim(),
          tool_name: toolName.trim(),
          path_pattern: pathPattern.trim(),
          expires_at: expires ?? undefined,
        })
        toast.success(t('exceptions.form.updated', 'Exception updated'))
      } else {
        const created = await triggerCreate({
          name: name.trim(),
          description: description.trim(),
          suppression_type: suppressionType,
          reason_code: reasonCode,
          rule_id: ruleId.trim() || undefined,
          tool_name: toolName.trim() || undefined,
          path_pattern: pathPattern.trim() || undefined,
          expires_at: expires ?? undefined,
        })
        if (created?.status === 'approved') {
          toast.success(t('exceptions.form.createdApproved', 'Exception created and approved'))
        } else {
          // Tier single: the requester decides alone at creation, and that
          // approval failed. The rule is saved: say so, and what to do now.
          toast.success(t('exceptions.form.submitted', 'Exception submitted for approval'), {
            description:
              created?.tier === 'single' && canDelete
                ? t(
                    'exceptions.form.ownApprovalFailed',
                    'It is saved, but your own approval failed. Another person can approve it, or you can delete it and create it again.'
                  )
                : t('exceptions.form.anotherApproves', 'Another person can approve it.'),
          })
        }
      }
      onSuccess?.()
      onOpenChange(false)
    } catch (err) {
      const message = getErrorMessage(err, '')
      const refused = refusedField(message)
      if (refused === 'criteria') {
        setRefusedCriteria(criteria)
        return
      }
      const field = isEdit ? null : refused
      if (field === 'reason') {
        setReasonError(t('findings.approvalDialog.reasonRequired', 'Choose a reason.'))
        return
      }
      if (field === 'description') {
        // The API names the note length the approval policy asks for.
        setDescriptionError(message)
        return
      }
      toast.error(
        getErrorMessage(
          err,
          isEdit
            ? t('exceptions.form.updateFailed', 'Could not update the exception')
            : t('exceptions.form.createFailed', 'Could not create the exception')
        )
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t('exceptions.form.editTitle', 'Edit exception')
              : t('exceptions.form.newTitle', 'New exception')}
          </DialogTitle>
          <DialogDescription>
            {isEdit
              ? t(
                  'exceptions.form.editDescription',
                  'Update the matching criteria or expiry of this exception.'
                )
              : t(
                  'exceptions.form.newDescription',
                  'Suppress false positives or accepted risks. New exceptions require approval before they take effect.'
                )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div ref={formRef} className="grid gap-4 py-2">
            {/* A new exception may start from one that repeats a decision
                already made; Use fills the match, the person still gives the
                reason and the note, and it waits for approval. */}
            <RuleSuggestions<SuppressionSuggestion>
              kind="suppression"
              enabled={open && !isEdit}
              onUse={(sg) => {
                setName(sg.rule.name.slice(0, 200))
                changeType(sg.rule.suppression_type)
                setToolName(sg.rule.tool_name)
                setRuleId(sg.rule.rule_id)
                setPathPattern('')
                setNameError(null)
              }}
            />
            <div className="grid gap-2">
              <Label htmlFor="suppression-name">
                {t('exceptions.form.name', 'Name')} <span className="text-destructive">*</span>
              </Label>
              <Input
                id="suppression-name"
                placeholder={t(
                  'exceptions.form.namePlaceholder',
                  'e.g. Ignore test-fixture secrets'
                )}
                value={name}
                onChange={(e) => {
                  setName(e.target.value)
                  setNameError(null)
                }}
                maxLength={200}
                aria-required
                {...fieldErrorProps('suppression-name', nameError).control}
              />
              <FieldError {...fieldErrorProps('suppression-name', nameError).message} />
            </div>

            {!isEdit && (
              <div className="grid gap-2">
                <Label htmlFor="suppression-type">
                  {t('exceptions.form.type', 'Type')} <span className="text-destructive">*</span>
                </Label>
                <Select
                  value={suppressionType}
                  onValueChange={(v) => changeType(v as SuppressionType)}
                >
                  <SelectTrigger id="suppression-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {TYPE_OPTIONS.map((type) => (
                      <SelectItem key={type} value={type}>
                        {suppressionTypeLabel(type, t)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            {!isEdit && (
              <ClosureReasonSelect
                id="suppression-reason"
                status={reasonStatus}
                value={reasonCode}
                onChange={(r) => {
                  setReasonCode(r)
                  setReasonError(null)
                }}
                error={reasonError}
                required
              />
            )}

            <div className="grid gap-2">
              <Label htmlFor="suppression-desc">
                {t('exceptions.form.description', 'Description')}
                {!isEdit && <span className="text-destructive"> *</span>}
              </Label>
              <Textarea
                id="suppression-desc"
                {...fieldErrorProps('suppression-desc', descriptionError).control}
                placeholder={t(
                  'exceptions.form.descriptionPlaceholder',
                  'Why is this finding being suppressed?'
                )}
                value={description}
                onChange={(e) => {
                  setDescription(e.target.value)
                  setDescriptionError(null)
                }}
                rows={2}
                maxLength={2000}
              />
              <FieldError {...fieldErrorProps('suppression-desc', descriptionError).message} />
            </div>

            <div className="rounded-lg border p-3 space-y-3">
              <p className="text-xs text-muted-foreground">
                {t(
                  'exceptions.form.criteriaHint',
                  'Matching criteria — provide a rule ID or a path pattern (at least one is required). Tool name further narrows the match.'
                )}
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="suppression-tool">
                    {t('exceptions.form.toolName', 'Tool name')}
                  </Label>
                  <Input
                    id="suppression-tool"
                    placeholder={example('semgrep')}
                    value={toolName}
                    onChange={(e) => setToolName(e.target.value)}
                    maxLength={100}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="suppression-rule-id">
                    {t('exceptions.form.ruleId', 'Rule ID')}
                  </Label>
                  <Input
                    id="suppression-rule-id"
                    placeholder={example('semgrep.sql-injection')}
                    {...fieldErrorProps('suppression-criteria', criteriaError).control}
                    value={ruleId}
                    onChange={(e) => setRuleId(e.target.value)}
                    maxLength={200}
                  />
                </div>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="suppression-path">
                  {t('exceptions.form.pathPattern', 'Path pattern')}
                </Label>
                <Input
                  id="suppression-path"
                  placeholder={example('tests/**')}
                  {...fieldErrorProps('suppression-criteria', criteriaError).control}
                  value={pathPattern}
                  onChange={(e) => setPathPattern(e.target.value)}
                  maxLength={500}
                />
              </div>
              <FieldError {...fieldErrorProps('suppression-criteria', criteriaError).message} />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="suppression-expires">{t('exceptions.form.endsAt', 'Ends')}</Label>
              <Input
                id="suppression-expires"
                type="datetime-local"
                required
                value={expiresAt}
                aria-invalid={endProblem !== null}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
              {endProblem ? (
                <p className="text-xs text-destructive" role="alert">
                  {endProblem === 'missing'
                    ? t('exceptions.form.endMissing', 'Choose when the exception ends.')
                    : endProblem === 'past'
                      ? t('exceptions.form.endPast', 'The end must be in the future.')
                      : t('exceptions.form.endTooLate', 'An exception ends within 365 days.')}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {t(
                    'exceptions.form.endsHint',
                    'Every exception ends: 90 days by default, at most 365 days. To keep suppressing after that, submit a new exception for approval.'
                  )}
                </p>
              )}
            </div>
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={isSubmitting}>
            {t('exceptions.form.cancel', 'Cancel')}
          </Button>
          <Button onClick={handleSubmit} disabled={isSubmitting}>
            {isSubmitting ? (
              <>
                <Loader2 className="me-2 h-4 w-4 animate-spin" />
                {isEdit
                  ? t('exceptions.form.saving', 'Saving...')
                  : t('exceptions.form.creating', 'Creating...')}
              </>
            ) : isEdit ? (
              t('exceptions.form.save', 'Save Changes')
            ) : (
              t('exceptions.form.create', 'Create exception')
            )}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
