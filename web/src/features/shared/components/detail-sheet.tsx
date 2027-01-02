/**
 * Detail sheet primitives — the one look for a `<Sheet side="right">` detail
 * view, taken from the Finding details drawer:
 *
 *   <SheetDetailToolbar title="Asset details" … />
 *   <DetailSheetHeader icon={Server} title={name} subtitle={…} status={…} badges={…} />
 *   <DetailCallout tone="warning" title="What is wrong" actions={…}>Why</DetailCallout>
 *   <DetailStatGrid>
 *     <DetailStat label="Jobs running" value={2} unit="/ 5" meter={…} />
 *   </DetailStatGrid>
 *   <DetailSections>
 *     <DetailSection title="Description" icon={FileText}>…</DetailSection>
 *     <DetailSection title="Properties">
 *       <DetailFieldGrid>
 *         <DetailField label="Owner reference">team-a</DetailField>
 *       </DetailFieldGrid>
 *     </DetailSection>
 *   </DetailSections>
 *
 * Rules these encode (see docs/ui-style-contract.md): a neutral icon tile, no
 * per-type colour or gradient; sections are separated by dividers, never wrapped
 * in bordered cards; labels are sentence case, small and muted.
 */

'use client'

import * as React from 'react'
import { ChevronRight, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { bodyAfterTitle } from '@/lib/repeated-text'
import { copyToClipboard } from '@/lib/clipboard'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { breakLongWords } from './break-text'
import { TITLE_LINES, useClamp } from './clamped-text'
import { Meter } from './meter'
import { DetailSectionBlock } from './detail/detail-section-block'
import { PropertyRow, PropertyRows } from './detail/property-list'
import { useDetailSurface } from './detail/detail-surface'

type IconType = React.ElementType

// ============================================================================
// DetailSheetHeader
// ============================================================================

export interface DetailSheetHeaderProps {
  /** Icon shown in a neutral tile left of the title. */
  icon?: IconType
  title: React.ReactNode
  subtitle?: React.ReactNode
  /** Right-aligned next to the title, e.g. a status badge. */
  status?: React.ReactNode
  /** Row of badges under the title. */
  badges?: React.ReactNode
  /** Row of secondary buttons under the badges. */
  actions?: React.ReactNode
  className?: string
}

export function DetailSheetHeader({
  icon: Icon,
  title,
  subtitle,
  status,
  badges,
  actions,
  className,
}: DetailSheetHeaderProps) {
  // At most two lines whatever the data: the whole name is the title and "Show more".
  const titleRef = React.useRef<HTMLHeadingElement>(null)
  const titleClamp = useClamp(titleRef, TITLE_LINES, typeof title === 'string' ? title : '')
  return (
    <div className={cn('space-y-3 px-4 pt-2 pb-4 sm:px-6', className)}>
      <div className="flex items-start gap-3">
        {Icon && (
          <div
            data-slot="detail-sheet-icon"
            aria-hidden
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground"
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
        <div className="min-w-0 flex-1">
          <h2
            ref={titleRef}
            {...titleClamp.textProps}
            className={cn(
              'text-lg leading-snug font-semibold break-words',
              titleClamp.textProps.className
            )}
          >
            {typeof title === 'string' ? breakLongWords(title) : title}
          </h2>
          {titleClamp.toggle}
          {subtitle && <p className="truncate text-sm text-muted-foreground">{subtitle}</p>}
        </div>
        {status && <div className="shrink-0">{status}</div>}
      </div>
      {badges && <div className="flex flex-wrap items-center gap-2">{badges}</div>}
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

// ============================================================================
// DetailSections — stacks sections with a divider between each
// ============================================================================

export function DetailSections({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div
      className={cn('flex flex-col gap-5 [&>*+*]:border-t [&>*+*]:pt-5', className)}
      {...props}
    />
  )
}

// ============================================================================
// DetailSection — heading (optional icon + count + actions) and its content
// ============================================================================

export interface DetailSectionProps {
  title: React.ReactNode
  icon?: IconType
  /** Shown as a small secondary badge after the heading. */
  count?: number
  /** Right-aligned controls in the heading row (edit, view all, …). */
  actions?: React.ReactNode
  children?: React.ReactNode
  className?: string
  /** For a link or a "show me" button that scrolls to the section. */
  id?: string
}

export function DetailSection({
  title,
  icon: Icon,
  count,
  actions,
  children,
  className,
  id,
}: DetailSectionProps) {
  // The section is a landmark named by its heading.
  const headingId = React.useId()
  // On a record's page the section is the page's flat block (no icon).
  if (useDetailSurface() === 'page')
    return (
      <DetailSectionBlock
        title={title}
        count={count}
        actions={actions}
        id={id}
        className={className}
      >
        {children}
      </DetailSectionBlock>
    )
  return (
    <section id={id} className={cn('min-w-0 space-y-3', className)} aria-labelledby={headingId}>
      {/* The row wraps: in a narrow column the actions drop to their own line
          (end-aligned) instead of squeezing the title to nothing or running
          past the section. The title keeps its natural width and truncates
          only when it alone is wider than the row. The actions end at the
          column edge, in line with the rows under them. */}
      <div
        data-slot="detail-section-head"
        className="flex min-h-7 flex-wrap items-center justify-between gap-x-2 gap-y-1"
      >
        <h3
          id={headingId}
          className="flex max-w-full min-w-0 items-center gap-2 text-sm font-semibold"
        >
          {Icon && <Icon className="h-4 w-4 shrink-0" />}
          <span className="truncate">{title}</span>
          {count !== undefined && (
            <Badge variant="secondary" className="text-xs tabular-nums">
              {count}
            </Badge>
          )}
        </h3>
        {actions && (
          <div
            data-slot="detail-section-actions"
            className="ms-auto flex max-w-full min-w-0 flex-wrap items-center justify-end gap-1"
          >
            {actions}
          </div>
        )}
      </div>
      {children}
    </section>
  )
}

// ============================================================================
// DetailFieldGrid / DetailField — label/value rows
// ============================================================================

export function DetailFieldGrid({ className, ...props }: React.ComponentProps<'dl'>) {
  // On a page: the label beside the value, as in the properties rail.
  if (useDetailSurface() === 'page')
    return <PropertyRows className={className}>{props.children}</PropertyRows>
  return (
    <dl className={cn('grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2', className)} {...props} />
  )
}

export interface DetailFieldProps {
  /** Sentence case, e.g. "Owner reference". */
  label: React.ReactNode
  /** The value. Nothing renders when it is null, undefined or ''. */
  children?: React.ReactNode
  /** Span both columns (long text, IDs, lists). */
  full?: boolean
  className?: string
}

export function DetailField({ label, children, full, className }: DetailFieldProps) {
  const surface = useDetailSurface()
  if (children === null || children === undefined || children === '') return null
  if (surface === 'page')
    return (
      <PropertyRow label={label} full={full} className={cn('md:items-baseline', className)}>
        {children}
      </PropertyRow>
    )
  return (
    <div className={cn('min-w-0 space-y-0.5', full && 'sm:col-span-2', className)}>
      {/* Label and value share one size; the label is muted (research/244). */}
      <dt className="text-body text-muted-foreground">{label}</dt>
      <dd className="text-body break-words">{children}</dd>
    </div>
  )
}

// ============================================================================
// DetailStatGrid / DetailStat — the headline numbers of a detail view
// ============================================================================

/**
 * The compact numbers under a detail view's header: one bordered strip split
 * into cells (not a card per number). Give it 2–4 `DetailStat`s and leave out
 * a number the data does not have rather than showing a dash.
 *
 * The columns follow the width the strip has, not the viewport (a container
 * query on a wrapper): two per row, and all in one row only where each cell
 * gets about 10rem. A drawer about 36rem wide on a wide screen keeps two per
 * row instead of four squeezed cells that cut their captions.
 */
const ONE_ROW: Record<number, string> = {
  1: 'grid-cols-1',
  2: 'grid-cols-2',
  3: '@min-[30rem]:grid-cols-3 @min-[30rem]:[&>*:last-child:nth-child(odd)]:col-span-1',
  4: '@min-[40rem]:grid-cols-4',
}
const ONE_ROW_MANY =
  '@min-[50rem]:grid-cols-[repeat(var(--detail-stat-cols),minmax(0,1fr))] @min-[50rem]:[&>*:last-child:nth-child(odd)]:col-span-1'

export function DetailStatGrid({ className, children, ...props }: React.ComponentProps<'dl'>) {
  const count = React.Children.toArray(children).filter(Boolean).length
  if (count === 0) return null
  return (
    // The wrapper is the container the columns measure; a caller's classes
    // (a width cap) go on it so the cap counts.
    <div data-slot="detail-stat-frame" className={cn('@container min-w-0', className)}>
      <dl
        data-slot="detail-stat-grid"
        className={cn(
          'grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border',
          // An odd count over two columns: the last cell takes the whole row
          // instead of leaving an empty, border-coloured cell beside it.
          '[&>*:last-child:nth-child(odd)]:col-span-2',
          ONE_ROW[count] ?? ONE_ROW_MANY
        )}
        style={{ '--detail-stat-cols': count } as React.CSSProperties}
        {...props}
      >
        {children}
      </dl>
    </div>
  )
}

export type DetailStatTone = 'default' | 'success' | 'warning' | 'destructive'

const STAT_TONE: Record<DetailStatTone, string> = {
  default: '',
  success: 'text-success',
  warning: 'text-warning',
  destructive: 'text-destructive',
}

export interface DetailStatProps {
  /** Sentence case, short ("Jobs running"). */
  label: string
  /** The number or short value; rendered with tabular figures. */
  value: React.ReactNode
  /** Smaller text right after the value ("/ 5"). */
  unit?: React.ReactNode
  /** One short muted line under the value; it wraps rather than being cut. */
  caption?: React.ReactNode
  /** A thin bar under the value (value / max), e.g. slots in use. */
  meter?: { value: number; max: number; label: string }
  /** Colour the value: only for a problem (style contract: never a zero). */
  tone?: DetailStatTone
  /** Hover text for the value (an exact time, the formula). */
  title?: string
  className?: string
}

export function DetailStat({
  label,
  value,
  unit,
  caption,
  meter,
  tone = 'default',
  title,
  className,
}: DetailStatProps) {
  return (
    <div className={cn('min-w-0 bg-card px-3 py-2.5', className)} data-slot="detail-stat">
      <dt className="text-xs break-words text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 flex min-w-0 items-baseline gap-1" title={title}>
        <span className={cn('truncate text-section tracking-tight tabular-nums', STAT_TONE[tone])}>
          {value}
        </span>
        {unit && (
          <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{unit}</span>
        )}
      </dd>
      {meter && (
        <dd className="mt-1.5">
          <Meter value={meter.value} max={meter.max} label={meter.label} tone={tone} />
        </dd>
      )}
      {caption && (
        <dd className="mt-1 min-w-0 text-xs break-words text-muted-foreground tabular-nums">
          {caption}
        </dd>
      )}
    </div>
  )
}

// ============================================================================
// DetailCallout — "what is wrong" right under a detail view's header
// ============================================================================

export type DetailCalloutTone = 'info' | 'warning' | 'destructive'

const CALLOUT_TONE: Record<DetailCalloutTone, { box: string; icon: string }> = {
  info: { box: 'border-info/30 bg-info/10', icon: 'text-info' },
  warning: { box: 'border-warning/40 bg-warning/10', icon: 'text-warning' },
  destructive: { box: 'border-destructive/30 bg-destructive/10', icon: 'text-destructive' },
}

export interface DetailCalloutProps {
  tone: DetailCalloutTone
  icon?: IconType
  /** The problem in plain words ("Nuclei templates: refresh failed"). */
  title: React.ReactNode
  /** Why it matters / what it means, one or two short sentences. */
  children?: React.ReactNode
  /** Buttons that fix it or lead to more (size="sm", outline). */
  actions?: React.ReactNode
  /**
   * The body is a layout row (text beside buttons), not prose: it fills the
   * box instead of stopping at the reading measure. Its paragraphs still stop.
   */
  fill?: boolean
  /** Accessible name for the region (defaults to the title's text). */
  label?: string
  className?: string
}

/**
 * A tinted box that says what is wrong with the record, why, and what to do
 * about it — the first thing in the body when there is a problem, nothing
 * when there is none. Theme tokens only, so it reads in dark mode.
 */
export function DetailCallout({
  tone,
  icon: Icon,
  title,
  children,
  actions,
  fill,
  label,
  className,
}: DetailCalloutProps) {
  const t = CALLOUT_TONE[tone]
  // A body that repeats its title says only what it adds ("Access revoked"
  // over "Access revoked. The sensor can no longer connect."). Text bodies
  // only; a body built of elements decides with bodyAfterTitle itself.
  const body =
    typeof title === 'string' && typeof children === 'string'
      ? bodyAfterTitle(title, children)
      : children
  return (
    <section
      aria-label={label}
      data-slot="detail-callout"
      data-tone={tone}
      className={cn('rounded-lg border px-3 py-2.5', t.box, className)}
    >
      <div className="flex items-start gap-2.5">
        {Icon && <Icon className={cn('mt-0.5 h-4 w-4 shrink-0', t.icon)} aria-hidden />}
        <div className="min-w-0 flex-1 space-y-1">
          <div className="text-sm font-medium break-words">{title}</div>
          {body && (
            <div className={cn('text-sm break-words text-muted-foreground', fill && 'max-w-none')}>
              {body}
            </div>
          )}
          {actions && <div className="flex flex-wrap items-center gap-2 pt-1.5">{actions}</div>}
        </div>
      </div>
    </section>
  )
}

// ============================================================================
// DetailDisclosure — "More details", "Show the error": trivia folded away
// ============================================================================

export interface DetailDisclosureProps {
  /** The toggle's text ("More details"). */
  summary: React.ReactNode
  children?: React.ReactNode
  className?: string
}

/**
 * A native `<details>`: keyboard operable, no state. For identity and trivia
 * at the end of a drawer, or a raw error under its plain-words explanation.
 */
export function DetailDisclosure({ summary, children, className }: DetailDisclosureProps) {
  return (
    <details className={cn('group text-sm', className)} data-slot="detail-disclosure">
      <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-sm text-xs text-muted-foreground select-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none [&::-webkit-details-marker]:hidden">
        <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" aria-hidden />
        {summary}
      </summary>
      {children}
    </details>
  )
}

// ============================================================================
// DetailCopyId — the record's ID, copied on click
// ============================================================================

export interface DetailCopyIdProps {
  id: string
  /** What the ID is, for the button's name and the toast ("Sensor ID"). */
  label?: string
  /** Translated button name; defaults to "Copy {label}". The ID follows it. */
  ariaLabel?: string
  /** Translated toast; defaults to "{label} copied". */
  copiedMessage?: string
  className?: string
}

export function DetailCopyId({
  id,
  label = 'ID',
  ariaLabel,
  copiedMessage,
  className,
}: DetailCopyIdProps) {
  const { t } = useTranslation()
  const lowerLabel = `${label.charAt(0).toLowerCase()}${label.slice(1)}`
  return (
    <button
      type="button"
      // The name contains the visible ID (WCAG 2.5.3, label in name), so a
      // speech user can say what they see.
      title={id}
      aria-label={`${ariaLabel ?? t('components.shared.detail.copy', 'Copy {label}', { label: lowerLabel })} ${id}`}
      className={cn(
        'inline-flex max-w-full items-center gap-1.5 rounded-sm font-mono text-xs text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none',
        className
      )}
      onClick={() => {
        copyToClipboard(id)
        toast.success(
          copiedMessage ?? t('components.shared.detail.copied', '{label} copied', { label })
        )
      }}
    >
      {/* An ID is copied, not read: it may end in an ellipsis, whole in the
          title, the accessible name and the clipboard. */}
      <span className="truncate" data-cut-tooltip="">
        {id}
      </span>
      <Copy className="h-3 w-3 shrink-0" aria-hidden />
    </button>
  )
}

// ============================================================================
// DetailChipList — tools, packages, capabilities: icon + name + version
// ============================================================================

export interface DetailChip {
  key: string
  /** Status icon in front of the name. */
  icon?: IconType
  /** Its colour, a theme token class ("text-success"). */
  iconClassName?: string
  /** The icon's accessible name ("ready", "not installed"). */
  iconLabel?: string
  label: React.ReactNode
  /** Muted name (not usable, not installed). */
  muted?: boolean
  /** Small muted parts after the name: a version, capabilities. */
  meta?: React.ReactNode
  /** A tag at the end ("not installed"). */
  tag?: React.ReactNode
  /** data-* attributes for tests and styling hooks. */
  data?: Record<string, string>
}

export interface DetailChipListProps {
  chips: DetailChip[]
  /** Accessible name of the list ("Tools"). */
  label: string
  /** What to show when there are none, in the reader's language. */
  empty: React.ReactNode
  className?: string
  /** Chips shown before "Show N more" (default `DETAIL_CHIP_LIMIT`). */
  limit?: number
}

/**
 * Chips shown before "Show N more": a member in 40 access groups or 200
 * schedules must not turn the sheet into a wall of chips.
 */
export const DETAIL_CHIP_LIMIT = 12

export function DetailChipList({
  chips,
  label,
  empty,
  className,
  limit = DETAIL_CHIP_LIMIT,
}: DetailChipListProps) {
  const { t } = useTranslation()
  const [expanded, setExpanded] = React.useState(false)
  if (chips.length === 0) return <span className="text-sm text-muted-foreground">{empty}</span>
  // Hiding a single chip behind a button saves nothing: show it.
  const capped = chips.length > limit + 1 && !expanded
  const shown = capped ? chips.slice(0, limit) : chips
  const toggle = chips.length > limit + 1 && (
    <li className="inline-flex">
      <button
        type="button"
        data-slot="detail-chip-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((v) => !v)}
        // 28 px like a chip; the hit area reaches 36 px for a finger.
        className="relative inline-flex h-7 items-center rounded-md px-2 text-sm text-muted-foreground underline-offset-3 after:absolute after:-inset-1 hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
      >
        {expanded
          ? t('common.showFewer', 'Show fewer')
          : t('common.table.showMore', 'Show {count} more', { count: chips.length - limit })}
      </button>
    </li>
  )
  return (
    <ul className={cn('flex flex-wrap gap-1.5', className)} aria-label={label}>
      {shown.map((c) => {
        const Icon = c.icon
        const data = Object.fromEntries(
          Object.entries(c.data ?? {}).map(([k, v]) => [`data-${k}`, v])
        )
        return (
          <li
            key={c.key}
            {...data}
            className="inline-flex h-7 max-w-full items-center gap-1.5 rounded-md border bg-card px-2 text-sm"
          >
            {Icon && (
              <Icon
                className={cn('h-3.5 w-3.5 shrink-0', c.iconClassName)}
                aria-label={c.iconLabel}
              />
            )}
            {/* A chip holds a name (a tool, a role): one line, whole in its title. */}
            <span
              className={cn('min-w-0 truncate', c.muted && 'text-muted-foreground')}
              title={typeof c.label === 'string' ? c.label : undefined}
              data-cut-tooltip=""
            >
              {c.label}
            </span>
            {/* Muted, so "Empty Team owner" reads as a name and its role. */}
            {c.meta != null && c.meta !== false && (
              <span
                data-slot="detail-chip-meta"
                className="inline-flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground"
              >
                {c.meta}
              </span>
            )}
            {c.tag}
          </li>
        )
      })}
      {toggle}
    </ul>
  )
}
