'use client'

import { useId, useRef, useState, type ReactNode } from 'react'
import { Lock } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { FieldError, fieldErrorProps } from './forms/field-error'
import { FIELD_CONTROL, FIELD_LAYOUT } from './forms/field-layout'

/**
 * The parts inside a framed `SettingsSection` (web/docs/ui-style-contract.md,
 * "Settings pages"):
 *
 * - `SettingsRow`: one setting on one line. What it is (label, hint) at the
 *   start, its control at the end. Below 45rem (a phone, a sheet) a switch or
 *   a short button stays at the end of the label's first line; a control that
 *   does not fit beside 13rem of text, and a `wide` control (a field, a
 *   select), goes under the text.
 * - `SettingsSwitchRow`: a row whose control is a switch.
 * - `SettingsSummaryRow`: a group of settings told in one line, whose editor
 *   opens on demand (a dialog; a bottom sheet on a phone) from its button.
 * - `SettingsBlock`: a padded block for anything else (a field grid, a note).
 * - `SettingsFieldGrid` + `SettingsField`: text fields with the label above,
 *   two equal halves of the row; a field alone on its line takes the line.
 *
 * The section owns the edges ("Page widths"): every field ends where
 * the section ends. A value that is short on purpose (a port, a
 * number of days) says so with `w-field-short`.
 *
 * Controls are the kit's (`Input`, `SelectTrigger`, `Button`) at the kit's
 * sizes: 32px, and 36px with 16px text below 768px.
 */

const DIVIDER = 'border-t border-border-subtle'

/**
 * A row whose control stays beside its text on a phone: the text and the
 * control share a wrapping line, the control at the top end (level with the
 * label's first line). The text keeps a 13rem basis, so a control wider than
 * the rest of the line (a long button) moves under the text instead of
 * squeezing it into a sliver. From 45rem the row is a two-column grid.
 */
export const SETTINGS_ROW_BESIDE = 'flex flex-wrap items-start justify-between gap-x-4 gap-y-3'

/**
 * The text box of a row: grows, and keeps 13rem beside a control on a phone.
 * Its hint wraps at the one reading measure (globals.css), like every hint.
 */
export const SETTINGS_ROW_TEXT = 'min-w-0 flex-[1_1_13rem]'

export interface SettingsRowProps {
  /** What the setting is. A string is drawn as the row label. */
  label: ReactNode
  /** An optional icon before the name (account rows). */
  icon?: ReactNode
  /** One or two sentences under the label. */
  hint?: ReactNode
  /** Id of the label element (point a control's `aria-labelledby` at it). */
  labelId?: string
  /** Id of the hint element (point a control's `aria-describedby` at it). */
  hintId?: string
  /** A text field or select as the control: it gets a column of its own width. */
  wide?: boolean
  /**
   * The control(s) at the row end. A switch stays level with the label's
   * first line at every width (it belongs to its label, not to the middle of
   * a long hint); any other control is centred on the row from 45rem.
   */
  children?: ReactNode
  className?: string
  id?: string
}

/** UI rules v2 (R2, R5): a visible hint is one sentence of 15 words at most. */
export const SETTINGS_HINT_MAX_WORDS = 15
const warnedHints = new Set<string>()

/** Development only: says once per text when a hint runs over the budget. */
export function warnLongHint(hint: ReactNode): void {
  if (process.env.NODE_ENV === 'production' || typeof hint !== 'string') return
  const words = hint.trim().split(/\s+/).filter(Boolean).length
  if (words <= SETTINGS_HINT_MAX_WORDS || warnedHints.has(hint)) return
  warnedHints.add(hint)
  console.warn(
    `SettingsRow: a ${words}-word hint (budget ${SETTINGS_HINT_MAX_WORDS}). Keep one short sentence; move the rest to a HintText tooltip or the docs (LearnMoreLink): "${hint.slice(0, 60)}…"`
  )
}

export function SettingsRow({
  label,
  icon,
  hint,
  labelId,
  hintId,
  wide = false,
  children,
  className,
  id,
}: SettingsRowProps) {
  warnLongHint(hint)
  const besideOnPhone = !wide && children != null
  return (
    <div
      id={id}
      data-slot="settings-row"
      className={cn(
        DIVIDER,
        'min-w-0 py-3.5 @[45rem]:grid @[45rem]:items-center',
        besideOnPhone ? SETTINGS_ROW_BESIDE : 'flex flex-col gap-3',
        // A field or select takes the second half of the row, the same half a
        // `SettingsFieldGrid` gives it. Beside any other control the text
        // stops at 52rem on a very wide row (80rem) and the control stands
        // right after it, so a switch stays near its label.
        wide
          ? '@[45rem]:grid-cols-2 @[45rem]:gap-x-4'
          : '@[45rem]:grid-cols-[minmax(0,1fr)_auto] @[45rem]:gap-x-8 @[80rem]:grid-cols-[minmax(0,52rem)_auto] @[80rem]:justify-start',
        className
      )}
    >
      <div className={cn(besideOnPhone ? SETTINGS_ROW_TEXT : 'min-w-0', icon && 'flex gap-3')}>
        {icon && (
          <span aria-hidden className="mt-0.5 shrink-0 text-muted-foreground [&_svg]:size-4">
            {icon}
          </span>
        )}
        {/* `self-baseline`: the row's first baseline is the label's, not the
            icon's, so a heading beside the rows lines up with it. */}
        <div className="min-w-0 flex-1 self-baseline">
          <div id={labelId} className="text-body font-medium">
            {label}
          </div>
          {hint && (
            <div id={hintId} className="mt-0.5 text-cap text-muted-foreground text-pretty">
              {hint}
            </div>
          )}
        </div>
      </div>
      {children && (
        <div
          data-slot="settings-row-action"
          className={cn(
            'flex min-w-0 flex-wrap items-center gap-2',
            besideOnPhone && 'max-w-full shrink-0',
            'has-[>[data-slot=switch]]:min-h-5 @[45rem]:has-[>[data-slot=switch]]:self-start',
            wide
              ? '*:data-[slot=select-trigger]:w-full @[45rem]:justify-self-stretch'
              : '@[45rem]:justify-self-end'
          )}
        >
          {children}
        </div>
      )}
    </div>
  )
}

export interface SettingsSwitchRowProps {
  label: string
  hint?: ReactNode
  checked: boolean
  onCheckedChange: (checked: boolean) => void
  disabled?: boolean
  id?: string
  className?: string
}

/** A setting that is on or off: the label names the switch, the hint describes it. */
export function SettingsSwitchRow({
  label,
  hint,
  checked,
  onCheckedChange,
  disabled,
  id,
  className,
}: SettingsSwitchRowProps) {
  const auto = useId()
  const switchId = id ?? `${auto}-switch`
  const hintId = `${auto}-hint`
  return (
    <SettingsRow
      className={className}
      label={<label htmlFor={switchId}>{label}</label>}
      hint={hint}
      hintId={hintId}
    >
      <Switch
        id={switchId}
        checked={checked}
        onCheckedChange={onCheckedChange}
        disabled={disabled}
        aria-describedby={hint ? hintId : undefined}
      />
    </SettingsRow>
  )
}

export interface SettingsSummaryRowProps {
  /** What the group of settings is ("False positives"). */
  label: string
  /** What is set, in plain words. */
  summary: ReactNode
  /** A second line under the summary (a waiting change). */
  note?: ReactNode
  /** The button's text: "Change", or "View" for someone who may not change it. */
  actionLabel: string
  onAction: () => void
  /** A hook on the button (the editor it opens), for tests and in-page links. */
  editor?: string
  id?: string
  className?: string
}

/**
 * A group of settings summarised on one row, its editor opened on demand: the
 * page stays a short list of what is set, and the detail is an overlay (owner
 * rules "do not cram", "one screen one job"). The button is named after the
 * row ("Change False positives") so every row's button has its own name.
 */
export function SettingsSummaryRow({
  label,
  summary,
  note,
  actionLabel,
  onAction,
  editor,
  id,
  className,
}: SettingsSummaryRowProps) {
  const auto = useId()
  const labelId = `${auto}-label`
  const hintId = `${auto}-hint`
  return (
    <SettingsRow
      id={id}
      className={className}
      label={label}
      labelId={labelId}
      hintId={hintId}
      hint={
        <>
          <span className="block">{summary}</span>
          {note && <span className="mt-0.5 block font-medium text-foreground">{note}</span>}
        </>
      }
    >
      <Button
        type="button"
        variant="outline"
        size="sm"
        data-editor={editor}
        aria-labelledby={`${auto}-action ${labelId}`}
        aria-describedby={hintId}
        onClick={onAction}
      >
        <span id={`${auto}-action`}>{actionLabel}</span>
      </Button>
    </SettingsRow>
  )
}

/** A padded block of a framed section: a field grid, a status line, a note. */
export function SettingsBlock({
  children,
  className,
  id,
  testId,
  divider = true,
}: {
  children: ReactNode
  className?: string
  id?: string
  testId?: string
  /** False when the block continues the row above it (no line, no top padding). */
  divider?: boolean
}) {
  return (
    <div
      id={id}
      data-testid={testId}
      data-slot="settings-block"
      className={cn('flex min-w-0 flex-col gap-3 pb-4', divider && cn(DIVIDER, 'pt-4'), className)}
    >
      {children}
    </div>
  )
}

/**
 * Fields side by side in two equal halves; one below the other when a half
 * would be under 16.25rem. A field alone on its line (an odd last one, or one
 * with `col-span-full`) takes the whole line, so the row never ends in an
 * empty column.
 */
export function SettingsFieldGrid({
  children,
  className,
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        'flex min-w-0 flex-wrap items-start gap-x-4 gap-y-3',
        '*:min-w-0 *:flex-[1_1_min(100%,max(16.25rem,50%_-_0.5rem))] [&>.col-span-full]:basis-full',
        className
      )}
    >
      {children}
    </div>
  )
}

/** What a `SettingsField` hands its control: spread it on the kit input. */
export interface SettingsFieldControl {
  id: string
  'aria-describedby'?: string
  'aria-invalid'?: true
}

export interface SettingsFieldProps {
  label: string
  /** Help under the control. */
  hint?: ReactNode
  /** A validation message: shown under the control, announced, tied to it. */
  error?: ReactNode
  /** Why the field cannot be changed by this user ("Owner only"): a quiet mark beside the label. */
  lock?: string
  /** Use this id for the control instead of a generated one (in-page links, tests). */
  id?: string
  className?: string
  /** The control: spread the props it is given on the kit `Input` / `SelectTrigger`. */
  children: (control: SettingsFieldControl) => ReactNode
}

/**
 * One labelled field: label above, the control, then its hint and its error.
 * The label is tied to the control by id; the hint and the error are tied to
 * it with `aria-describedby`, and an error marks it `aria-invalid`.
 */
export function SettingsField({
  label,
  hint,
  error,
  lock,
  id,
  className,
  children,
}: SettingsFieldProps) {
  const auto = useId()
  const controlId = id ?? `${auto}-control`
  const hintId = `${controlId}-hint`
  const errorId = `${controlId}-error`
  const describedBy = [error ? errorId : null, hint ? hintId : null].filter(Boolean).join(' ')
  return (
    <div data-slot="settings-field" className={cn('@container/field min-w-0', className)}>
      <div className={FIELD_LAYOUT}>
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <label htmlFor={controlId} className="text-dense font-medium">
            {label}
          </label>
          {lock && (
            <span className="inline-flex items-center gap-1 text-cap text-muted-foreground">
              <Lock className="size-3 shrink-0" aria-hidden />
              {lock}
            </span>
          )}
        </div>
        <div className={FIELD_CONTROL}>
          {children({
            id: controlId,
            'aria-describedby': describedBy || undefined,
            'aria-invalid': error ? true : undefined,
          })}
        </div>
        {error && (
          <p id={errorId} role="alert" className="text-cap font-medium text-destructive">
            {error}
          </p>
        )}
        {hint && (
          <p id={hintId} className="text-cap text-muted-foreground text-pretty">
            {hint}
          </p>
        )}
      </div>
    </div>
  )
}

export interface SettingsValueProps extends Partial<SettingsFieldControl> {
  /** The saved value; empty shows "Not set". */
  value?: ReactNode
  /** Monospaced (an address, a key, a slug). */
  mono?: boolean
}

/**
 * A setting this user cannot change, shown as text in its field (the
 * `SettingsField` child for a reader): never a disabled input, which reads as
 * a control that is broken rather than a value.
 */
export function SettingsValue({
  value,
  mono,
  id,
  'aria-describedby': describedBy,
}: SettingsValueProps) {
  const { t } = useTranslation()
  const empty = value === undefined || value === null || value === ''
  return (
    <p
      id={id}
      aria-describedby={describedBy}
      data-slot="settings-value"
      className={cn(
        'flex min-h-9 min-w-0 items-center break-words text-body',
        mono && 'font-mono',
        empty && 'text-muted-foreground'
      )}
    >
      {empty ? t('settings.value.notSet', 'Not set') : value}
    </p>
  )
}

export interface SettingsEditRowProps {
  label: string
  /** The current value; empty means "not set". */
  value?: string | null
  /** Shown when there is no value. */
  emptyText: string
  /** Saves the new value; reject with an Error to keep the field open. */
  onSave: (value: string) => Promise<unknown>
  /** Set when an identity provider owns the value: no Edit, this note instead. */
  readOnlyNote?: string
  /** No Edit and no note (a value nobody changes here, such as the e-mail). */
  readOnly?: boolean
  type?: 'text' | 'tel'
  maxLength?: number
  /** Beside the value when reading (a tag such as Verified). */
  badge?: ReactNode
  icon?: ReactNode
}

/**
 * A row read first. Edit opens the field in the row with Save and Cancel:
 * Enter saves, Escape cancels, focus returns to the Edit button, and an error
 * stays under the field (docs/specs/account-area.md, R6).
 */
export function SettingsEditRow({
  label,
  value,
  emptyText,
  onSave,
  readOnlyNote,
  readOnly = false,
  type = 'text',
  maxLength,
  badge,
  icon,
}: SettingsEditRowProps) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const editRef = useRef<HTMLButtonElement>(null)
  const errId = useId()
  const current = value ?? ''

  function close() {
    setEditing(false)
    setError(null)
    // The Edit button is back after this render.
    setTimeout(() => editRef.current?.focus(), 0)
  }
  async function save() {
    setSaving(true)
    setError(null)
    try {
      await onSave(draft.trim())
      setSaving(false)
      close()
    } catch (e) {
      setSaving(false)
      setError(
        e instanceof Error && e.message ? e.message : t('common.saveFailed', 'Could not save')
      )
    }
  }

  if (editing) {
    return (
      <div data-slot="settings-row" className={cn(DIVIDER, 'min-w-0 py-3.5')}>
        <label htmlFor={`${errId}-in`} className="text-body font-medium">
          {label}
        </label>
        <div className="mt-2 min-w-0">
          <Input
            id={`${errId}-in`}
            type={type}
            value={draft}
            maxLength={maxLength}
            autoFocus
            {...fieldErrorProps(errId, error).control}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                if (!saving) void save()
              } else if (e.key === 'Escape') {
                e.preventDefault()
                close()
              }
            }}
          />
          <FieldError {...fieldErrorProps(errId, error).message} className="mt-1 block" />
        </div>
        <div className="mt-2 flex gap-2">
          <Button onClick={() => void save()} disabled={saving}>
            {t('common.save', 'Save')}
          </Button>
          <Button variant="outline" onClick={close} disabled={saving}>
            {t('common.cancel', 'Cancel')}
          </Button>
        </div>
      </div>
    )
  }

  return (
    <div data-slot="settings-row" className={cn(DIVIDER, 'flex min-w-0 items-center gap-3 py-3.5')}>
      {icon && (
        <span aria-hidden className="shrink-0 text-muted-foreground [&_svg]:size-4">
          {icon}
        </span>
      )}
      <div className="min-w-0 flex-1">
        <div className="text-cap text-muted-foreground">{label}</div>
        <div className="min-w-0">
          {current ? (
            <div className="truncate text-body font-medium" title={current}>
              {current}
            </div>
          ) : (
            <div className="text-body text-muted-foreground">{emptyText}</div>
          )}
          {badge && <div className="mt-1">{badge}</div>}
        </div>
        {readOnlyNote && <div className="text-cap text-muted-foreground">{readOnlyNote}</div>}
      </div>
      {!readOnlyNote && !readOnly && (
        <Button
          ref={editRef}
          variant="outline"
          className="shrink-0"
          aria-label={
            current
              ? t('common.editNamed', 'Edit {name}', { name: label })
              : `${t('common.add', 'Add')} ${label}`
          }
          onClick={() => {
            setDraft(current)
            setEditing(true)
          }}
        >
          {current ? t('common.edit', 'Edit') : t('common.add', 'Add')}
        </Button>
      )}
    </div>
  )
}
