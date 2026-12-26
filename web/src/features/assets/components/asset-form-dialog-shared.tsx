'use client'

import { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { normalizeAssetName } from '@/features/assets/lib/normalize'
import { nameProblemText, typedNameProblem } from '@/features/assets/lib/typed-name'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { TagInput } from '@/components/ui/tag-input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { Checkbox } from '@/components/ui/checkbox'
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
import { AssetGroupSelect } from '@/features/asset-groups'
import { AssetRiskImpactNotice, type RiskNoticeState } from './asset-risk-impact-notice'
import type { FormFieldConfig } from '../types/form-field.types'
import type { Asset } from '../types'
import { IMPACT_RATING_OPTIONS } from '../types'
import { ASSET_CRITICALITY_LEVELS, criticalityOptions } from '@/lib/criticality'

interface AssetFormDialogSharedProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  fields: FormFieldConfig[]
  asset?: Asset | null
  assetType?: string // For normalize preview (RFC-001)
  /** The sub-type the name is checked for (a website's name is a web address). */
  assetSubType?: string
  onSubmit: (data: Record<string, unknown>) => Promise<AssetFormResult>
  isSubmitting: boolean
  includeGroupSelect?: boolean
}

/**
 * What a submit answers: saved (true), not saved (false), or not saved
 * because of these fields (field name to the sentence shown under it).
 */
export type AssetFormResult = boolean | { fieldErrors: Record<string, string> }

// Universal CTEM classification fields shown on every asset form regardless of
// per-type config. The backend infers these on ingest, but an operator must be
// able to set/override them — previously they were hardcoded on create
// (medium/internal/unknown) and never editable.
const CRITICALITY_OPTIONS = criticalityOptions(ASSET_CRITICALITY_LEVELS)
const SCOPE_OPTIONS = [
  { value: 'internal', label: 'Internal' },
  { value: 'external', label: 'External' },
  { value: 'cloud', label: 'Cloud' },
  { value: 'partner', label: 'Partner' },
  { value: 'vendor', label: 'Vendor' },
  { value: 'shadow', label: 'Shadow IT' },
]
const EXPOSURE_OPTIONS = [
  { value: 'public', label: 'Public' },
  { value: 'restricted', label: 'Restricted' },
  { value: 'private', label: 'Private' },
  { value: 'isolated', label: 'Isolated' },
  { value: 'unknown', label: 'Unknown' },
]

// CTEM Scoping critical-asset register: CIA impact ratings (api #467). A
// dimension may be left unrated. Radix <SelectItem> can't use an empty
// value, so an explicit "Not rated" option carries a sentinel that we map
// back to '' (the value the backend interprets as "clear/unset").
const IMPACT_UNRATED = 'unrated'
const CIA_FIELDS = [
  {
    name: 'impactConfidentiality' as const,
    label: 'Confidentiality Impact',
  },
  { name: 'impactIntegrity' as const, label: 'Integrity Impact' },
  { name: 'impactAvailability' as const, label: 'Availability Impact' },
]

/** The asset's own tags (not a list property, which stays comma-separated text). */
function isAssetTags(field: FormFieldConfig): boolean {
  return field.type === 'tags' && field.name === 'tags' && !field.isMetadata
}

/** The asset's tags, as the form shows them. */
function initialTagLists(
  fields: FormFieldConfig[],
  asset?: Asset | null
): Record<string, string[]> {
  const lists: Record<string, string[]> = {}
  for (const field of fields) {
    if (!isAssetTags(field)) continue
    const raw = asset?.tags
    lists[field.name] = Array.isArray(raw) ? raw.map(String) : []
  }
  return lists
}

function getInitialValues(
  fields: FormFieldConfig[],
  asset?: Asset | null
): Record<string, string | boolean | number> {
  const values: Record<string, string | boolean | number> = {}
  for (const field of fields) {
    if (asset) {
      const raw = field.isMetadata
        ? (asset.metadata as Record<string, unknown>)?.[field.name]
        : (asset[field.name as keyof typeof asset] as unknown)
      if (field.type === 'boolean') {
        values[field.name] = raw === true
      } else if (isAssetTags(field)) {
        // The asset's tags are edited as chips (initialTagLists): a tag is
        // never split or cut by a text field.
        values[field.name] = ''
      } else if (field.type === 'tags' && Array.isArray(raw)) {
        values[field.name] = raw.join(', ')
      } else {
        values[field.name] = raw != null ? String(raw) : ''
      }
    } else {
      values[field.name] = field.defaultValue ?? (field.type === 'boolean' ? false : '')
    }
  }
  // owner_ref is a top-level Asset field exposed by the backend; surface it
  // in every form regardless of per-type config so users can label ownership
  // without us threading it through 24 separate config files.
  values.ownerRef = asset?.ownerRef ?? ''
  // Universal CTEM classification — prefill from the asset (edit) or sensible
  // defaults (create) so the operator sees and can change what the backend inferred.
  values.criticality = asset?.criticality ?? 'medium'
  values.scope = asset?.scope ?? 'internal'
  values.exposure = asset?.exposure ?? 'unknown'
  // CIA impact ratings — default to '' (not rated). Stored as '' | rating.
  values.impactConfidentiality = asset?.impactConfidentiality ?? ''
  values.impactIntegrity = asset?.impactIntegrity ?? ''
  values.impactAvailability = asset?.impactAvailability ?? ''
  return values
}

export function AssetFormDialogShared({
  open,
  onOpenChange,
  title,
  description,
  assetType,
  assetSubType,
  fields,
  asset,
  onSubmit,
  isSubmitting,
  includeGroupSelect,
}: AssetFormDialogSharedProps) {
  const { t } = useTranslation()
  const [formData, setFormData] = useState<Record<string, string | boolean | number>>(() =>
    getInitialValues(fields, asset)
  )
  const [tagLists, setTagLists] = useState<Record<string, string[]>>(() =>
    initialTagLists(fields, asset)
  )
  const [groupId, setGroupId] = useState(asset?.groupId || '')
  const [errors, setErrors] = useState<Record<string, string>>({})
  const formRef = useRef<HTMLDivElement>(null)
  const [riskReason, setRiskReason] = useState('')
  const [riskState, setRiskState] = useState<RiskNoticeState>({
    needsReason: false,
    blocked: false,
  })

  useEffect(() => {
    if (open) {
      setRiskReason('')
      setFormData(getInitialValues(fields, asset))
      setTagLists(initialTagLists(fields, asset))
      setGroupId(asset?.groupId || '')
      setErrors({})
    }
  }, [open, asset, fields])

  const handleChange = useCallback((name: string, value: string | boolean | number) => {
    setFormData((prev) => ({ ...prev, [name]: value }))
    // A field that is being corrected no longer shows its old error.
    setErrors((prev) => {
      if (!(name in prev)) return prev
      const { [name]: _fixed, ...rest } = prev
      return rest
    })
  }, [])

  // Every invalid field is marked in one pass and the first one gets the focus.
  const showErrors = useCallback(
    (found: Record<string, string>) => {
      setErrors(found)
      const first = fields.find((f) => found[f.name])
      if (first) document.getElementById(first.name)?.focus()
    },
    [fields]
  )

  // The name as a name of its type. An edit that leaves the name alone is
  // never held up by it (a scanner may have reported an unusual one).
  const nameProblem = useMemo(() => {
    const typed = String(formData.name ?? '')
    if (asset && typed.trim() === asset.name) return null
    return typedNameProblem(typed, assetType, assetSubType)
  }, [asset, assetSubType, assetType, formData.name])

  // Required fields, and the name as a name of its type.
  const validate = useCallback((): boolean => {
    const newErrors: Record<string, string> = {}
    for (const field of fields) {
      if (!field.required) continue
      const raw = formData[field.name]
      if (field.type === 'boolean') continue // booleans always have a value
      if (raw === undefined || raw === '' || raw === null) {
        newErrors[field.name] = t('assets.form.required', '{field} is required', {
          field: field.label,
        })
      }
    }
    if (!newErrors.name && nameProblem && fields.some((f) => f.name === 'name')) {
      newErrors.name = nameProblemText(t, nameProblem)
    }
    showErrors(newErrors)
    return Object.keys(newErrors).length === 0
  }, [fields, formData, nameProblem, showErrors, t])

  // List properties (comma-separated): dedup and length validation
  const sanitizeList = useCallback((raw: string): string[] => {
    return [
      ...new Set(
        raw
          .split(',')
          .map((s) => s.trim().slice(0, 50))
          .filter(Boolean)
      ),
    ]
  }, [])

  const handleSubmit = async () => {
    // The button stays pressable: pressing it with a required field empty
    // names every such field under it and moves to the first.
    if (!validate()) {
      focusFirstInvalid(formRef.current)
      return
    }

    const data: Record<string, unknown> = {}

    for (const field of fields) {
      const raw = formData[field.name]
      if (isAssetTags(field)) {
        data[field.name] = tagLists[field.name] ?? []
      } else if (field.type === 'tags' && typeof raw === 'string') {
        data[field.name] = sanitizeList(raw)
      } else if (field.type === 'number' && typeof raw === 'string') {
        data[field.name] = raw ? Number(raw) : undefined
      } else {
        data[field.name] = raw
      }
    }

    // Forward owner_ref. Trim and only send when non-empty so we don't reset
    // a previously-set value to '' on partial updates.
    const ownerRefRaw = formData.ownerRef
    if (typeof ownerRefRaw === 'string') {
      const trimmed = ownerRefRaw.trim().slice(0, 500)
      data.ownerRef = trimmed || undefined
    }

    // Forward the universal CTEM classification so create/update persist what
    // the operator chose instead of hardcoded defaults.
    data.criticality = formData.criticality
    data.scope = formData.scope
    data.exposure = formData.exposure
    if (asset && riskState.needsReason && riskReason.trim()) {
      data.riskChangeReason = riskReason.trim()
    }

    // Forward CIA impact ratings. '' means "not rated" — for update the
    // backend treats '' as clear, and for create it's simply omitted.
    for (const cia of CIA_FIELDS) {
      data[cia.name] = formData[cia.name] ?? ''
    }

    if (includeGroupSelect) {
      data.groupId = groupId
    }

    const result = await onSubmit(data)
    if (result === true) {
      onOpenChange(false)
    } else if (result !== false) {
      showErrors(result.fieldErrors)
    }
  }

  // A change the approval policy blocks, or one that still needs its reason
  // (asked in the notice above the footer), keeps the button off.
  const riskBlocksSubmit =
    !!asset && (riskState.blocked || (riskState.needsReason && !riskReason.trim()))
  const renderField = (field: FormFieldConfig) => {
    const value = formData[field.name]
    const invalid = fieldErrorProps(field.name, errors[field.name]).control

    switch (field.type) {
      case 'textarea':
        return (
          <Textarea
            id={field.name}
            value={String(value ?? '')}
            onChange={(e) => handleChange(field.name, e.target.value)}
            placeholder={field.placeholder}
            rows={3}
            {...invalid}
          />
        )

      case 'select':
        return (
          <Select value={String(value ?? '')} onValueChange={(v) => handleChange(field.name, v)}>
            <SelectTrigger id={field.name} {...invalid}>
              <SelectValue
                placeholder={
                  field.placeholder ||
                  t('assets.form.selectField', 'Select {field}', {
                    field: field.label.toLowerCase(),
                  })
                }
              />
            </SelectTrigger>
            <SelectContent>
              {field.options?.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )

      case 'boolean':
        return (
          <div className="flex items-center gap-2 pt-2">
            <Checkbox
              id={field.name}
              checked={value === true}
              onCheckedChange={(checked) => handleChange(field.name, checked === true)}
            />
            <Label htmlFor={field.name} className="text-sm font-normal cursor-pointer">
              {field.placeholder || field.label}
            </Label>
          </div>
        )

      case 'number':
        return (
          <Input
            id={field.name}
            type="number"
            value={String(value ?? '')}
            onChange={(e) => handleChange(field.name, e.target.value)}
            placeholder={field.placeholder}
            {...invalid}
          />
        )

      case 'tags':
        if (!isAssetTags(field)) {
          return (
            <Input
              id={field.name}
              value={String(value ?? '')}
              onChange={(e) => handleChange(field.name, e.target.value)}
              placeholder={
                field.placeholder || t('assets.form.csvPlaceholder', 'Comma-separated values')
              }
              maxLength={500}
              {...invalid}
            />
          )
        }
        return (
          <TagInput
            id={field.name}
            value={tagLists[field.name] ?? []}
            onChange={(tags) => setTagLists((prev) => ({ ...prev, [field.name]: tags }))}
            placeholder={t('assets.form.tagsPlaceholder', 'Type a tag and press Enter')}
            maxTags={50}
          />
        )

      default:
        return (
          <Input
            id={field.name}
            value={String(value ?? '')}
            onChange={(e) => handleChange(field.name, e.target.value)}
            placeholder={field.placeholder}
            maxLength={255}
            {...invalid}
          />
        )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {/*
            Always render DialogDescription. Radix requires either a
            description or `aria-describedby={undefined}` on DialogContent;
            without it React logs a "Missing Description" warning. The
            previous version only rendered it when the parent passed a
            description prop, leaving Edit dialog (no description prop)
            triggering the warning.
          */}
          <DialogDescription>
            {description ??
              t(
                'assets.form.defaultDescription',
                'Fill in the form below and save to apply your changes.'
              )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div ref={formRef} className="space-y-4 py-4">
            {fields.map((field) => (
              <div key={field.name} className={field.fullWidth ? '' : ''}>
                {field.type !== 'boolean' && (
                  <Label htmlFor={field.name} className="text-sm font-medium">
                    {field.label}
                    {field.required && <span className="text-destructive ms-1">*</span>}
                  </Label>
                )}
                <div className="mt-1.5">{renderField(field)}</div>
                <FieldError
                  {...fieldErrorProps(field.name, errors[field.name]).message}
                  className="mt-1"
                />
                {/* Normalize preview for name field (RFC-001) */}
                {field.name === 'name' &&
                  assetType &&
                  formData.name &&
                  !nameProblem &&
                  (() => {
                    const normalized = normalizeAssetName(String(formData.name), assetType)
                    if (normalized && normalized !== String(formData.name)) {
                      return (
                        <p className="text-xs text-muted-foreground mt-1">
                          {t('assets.form.savedAs', 'Will be saved as:')}{' '}
                          <code className="bg-muted px-1 rounded">{normalized}</code>
                        </p>
                      )
                    }
                    return null
                  })()}
              </div>
            ))}

            {/* Universal CTEM classification — settable on every asset type. The
              backend infers these on ingest; here the operator can override. */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              {(
                [
                  {
                    name: 'criticality',
                    label: t('assets.badge.criticality', 'Criticality'),
                    options: CRITICALITY_OPTIONS,
                  },
                  {
                    name: 'scope',
                    label: t('scope.check.column', 'Scope'),
                    options: SCOPE_OPTIONS,
                  },
                  {
                    name: 'exposure',
                    label: t('assets.badge.exposure', 'Exposure'),
                    options: EXPOSURE_OPTIONS,
                  },
                ] as const
              ).map((f) => (
                <div key={f.name}>
                  <Label htmlFor={f.name} className="text-sm font-medium">
                    {f.label}
                  </Label>
                  <div className="mt-1.5">
                    <Select
                      value={String(formData[f.name] ?? '')}
                      onValueChange={(v) => handleChange(f.name, v)}
                    >
                      <SelectTrigger
                        id={f.name}
                        {...fieldErrorProps(f.name, errors[f.name]).control}
                      >
                        <SelectValue
                          placeholder={t('assets.form.selectField', 'Select {field}', {
                            field: f.label.toLowerCase(),
                          })}
                        />
                      </SelectTrigger>
                      <SelectContent>
                        {f.options.map((opt) => (
                          <SelectItem key={opt.value} value={opt.value}>
                            {f.name === 'criticality'
                              ? t(`criticality.${opt.value}`, opt.label)
                              : t(`assets.form.${f.name}.${opt.value}`, opt.label)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <FieldError
                    {...fieldErrorProps(f.name, errors[f.name]).message}
                    className="mt-1"
                  />
                </div>
              ))}
            </div>

            {/* Lowering exposure or criticality: the impact on the open findings,
              the approval it needs and its reason (edit only). */}
            {asset && (
              <AssetRiskImpactNotice
                asset={asset}
                criticality={String(formData.criticality ?? '')}
                exposure={String(formData.exposure ?? '')}
                reason={riskReason}
                onReasonChange={setRiskReason}
                onStateChange={setRiskState}
              />
            )}

            {/* CTEM Scoping — CIA business-impact ratings (api #467). Each
              dimension is optional; "Not rated" leaves it unset. Distinct
              from Criticality above (one overall level) — these capture the
              consequence of losing Confidentiality, Integrity, or
              Availability independently. */}
            <div>
              <Label className="text-sm font-medium">
                {t('assets.form.cia', 'Business Impact (CIA)')}
              </Label>
              <div className="mt-1.5 grid grid-cols-1 gap-4 sm:grid-cols-3">
                {CIA_FIELDS.map((f) => {
                  const current = String(formData[f.name] ?? '')
                  return (
                    <div key={f.name}>
                      <Label htmlFor={f.name} className="text-xs text-muted-foreground">
                        {t(`assets.form.${f.name}`, f.label)}
                      </Label>
                      <div className="mt-1">
                        <Select
                          value={current === '' ? IMPACT_UNRATED : current}
                          onValueChange={(v) => handleChange(f.name, v === IMPACT_UNRATED ? '' : v)}
                        >
                          <SelectTrigger
                            id={f.name}
                            {...fieldErrorProps(f.name, errors[f.name]).control}
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value={IMPACT_UNRATED}>
                              {t('criticality.none', 'Not rated')}
                            </SelectItem>
                            {IMPACT_RATING_OPTIONS.map((opt) => (
                              <SelectItem key={opt.value} value={opt.value}>
                                {t(`assets.form.impact.${opt.value}`, opt.label)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                      <FieldError
                        {...fieldErrorProps(f.name, errors[f.name]).message}
                        className="mt-1"
                      />
                    </div>
                  )
                })}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {t(
                  'assets.form.ciaHint',
                  "Optional — how severe the impact would be if this asset's confidentiality, integrity, or availability were compromised."
                )}
              </p>
            </div>

            {/* Owner reference — universal field for all asset types. Free-text
              label like a team name, contact email, or cost center. */}
            <div>
              <Label htmlFor="ownerRef" className="text-sm font-medium">
                {t('assets.form.ownerRef', 'Owner Reference')}
              </Label>
              <div className="mt-1.5">
                <Input
                  id="ownerRef"
                  value={String(formData.ownerRef ?? '')}
                  onChange={(e) => handleChange('ownerRef', e.target.value)}
                  placeholder={t('assets.form.ownerRefPlaceholder', 'Team / contact / cost center')}
                  maxLength={500}
                  {...fieldErrorProps('ownerRef', errors.ownerRef).control}
                />
              </div>
              <FieldError
                {...fieldErrorProps('ownerRef', errors.ownerRef).message}
                className="mt-1"
              />
              <p className="text-xs text-muted-foreground mt-1">
                {t(
                  'assets.form.ownerRefHint',
                  'Optional. If it is the email of a member, that member becomes a primary owner (see the Owners tab).'
                )}
              </p>
            </div>

            {/* Group is a create-time convenience only. On edit we have no way to
              show/reconcile an asset's *current* group membership (it isn't part
              of the asset record and is many-to-many), so showing the picker
              there would imply a change that silently no-ops. Manage membership
              of an existing asset from the Asset Groups page instead. */}
            {includeGroupSelect && !asset && (
              <div>
                <Label className="text-sm font-medium">{t('assets.form.group', 'Group')}</Label>
                <div className="mt-1.5">
                  <AssetGroupSelect value={groupId} onValueChange={setGroupId} />
                </div>
              </div>
            )}
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={isSubmitting}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button onClick={handleSubmit} disabled={isSubmitting || riskBlocksSubmit}>
            {isSubmitting
              ? t('assets.form.saving', 'Saving...')
              : asset
                ? t('assets.form.saveChanges', 'Save changes')
                : t('assets.form.create', 'Create')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
