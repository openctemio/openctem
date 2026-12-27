'use client'

import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface SettingsSectionProps {
  /** Section heading, sentence case. */
  title: string
  /** One line under the heading. */
  description?: ReactNode
  /** Right-aligned actions on the heading row (e.g. a Save button). */
  actions?: ReactNode
  /** A quiet note at the end of the heading row ("Last changed by …"). Framed sections only. */
  meta?: ReactNode
  children?: ReactNode
  className?: string
  /** Heading id, for aria-labelledby / in-page links. */
  id?: string
  /**
   * The settings-page look: a flat section (no card) whose rows and blocks
   * (`SettingsRow`, `SettingsBlock`) are divided by hairlines, with a hairline
   * above every section but the first. Use it inside `SettingsPage`.
   */
  framed?: boolean
  /** A test hook on the section element. */
  testId?: string
  /**
   * With `framed`: the rows stand in one bordered card under the heading
   * (the account pages, docs/specs/account-area.md R1). Same rows, same
   * dividers; only the frame differs.
   */
  card?: boolean
  /**
   * `table`: the rows are a table or a list with columns. The heading stays
   * above it at every width, so the table keeps the page's whole width.
   */
  rows?: 'table'
}

/** The card frame: one bordered group of rows. */
export const SETTINGS_CARD_FRAME =
  '@container min-w-0 rounded-lg border border-border-subtle bg-card px-4 [&_[data-slot=settings-row]:first-child]:border-t-0 [&>ul>li:first-child]:border-t-0'

/** The heading of a group of rows, standing above its card (never inside it). */
const GROUP_HEADING = 'text-dense font-semibold'

/**
 * A card of rows. With `title` the heading stands above the card, with the
 * optional `actions` at the end of its row; without it `label` names the card
 * for screen readers.
 */
export function SettingsGroup({
  label,
  title,
  actions,
  children,
  className,
  id,
}: {
  label?: string
  title?: string
  actions?: ReactNode
  id?: string
  children: ReactNode
  className?: string
}) {
  const headingId = id && title ? `${id}-title` : undefined
  return (
    <section
      id={id}
      data-slot="settings-group"
      aria-label={title ? undefined : label}
      aria-labelledby={headingId}
      className={cn('min-w-0', className)}
    >
      {title && (
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 pb-2">
          <h2 id={headingId} className={GROUP_HEADING}>
            {title}
          </h2>
          {actions && <div className={SETTINGS_SECTION_ACTIONS}>{actions}</div>}
        </div>
      )}
      <div className={SETTINGS_CARD_FRAME}>{children}</div>
    </section>
  )
}

/**
 * The frame every section of a settings column shares: a hairline and 16px
 * above every section but the first. `DangerZone` uses it too. Inside a
 * form-width page on a wide main area the section is two columns, its
 * heading (`data-slot="settings-section-head"`) beside its rows
 * (`data-slot="settings-section-body"`): globals.css, "Page widths".
 */
export const SETTINGS_SECTION_FRAME =
  '@container min-w-0 border-t border-border-subtle pt-4 first:border-t-0 first:pt-0'

/**
 * The rows of a framed section. The rows' width rules (`@[45rem]:`) read
 * this box, so they follow the rows' own column when the heading stands
 * beside them.
 */
export const SETTINGS_SECTION_BODY = '@container min-w-0'

/**
 * The actions box of a section heading. It may shrink to the column (no
 * `shrink-0`): when it wraps under the title on a phone, two long buttons
 * wrap inside it instead of running past the column's edge.
 */
export const SETTINGS_SECTION_ACTIONS = 'flex min-w-0 max-w-full flex-wrap items-center gap-2'

/**
 * The title box of a section heading. Its 12rem basis leaves room for a
 * chevron, a switch or one short button beside the title on a 390px phone
 * (a 348px column): only actions that truly do not fit (two long buttons)
 * wrap under it.
 */
export const SETTINGS_SECTION_TITLE = 'min-w-0 flex-[1_1_12rem]'

/** The heading row of a framed section. */
export const SETTINGS_SECTION_HEAD =
  'flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 pb-4'

/**
 * A titled block on a settings page: `text-section` heading (style contract
 * section 4), optional description and actions, then content.
 *
 * `framed` is the look of the settings family (web/docs/ui-style-contract.md,
 * "Settings pages"): no card; the children are `SettingsRow` / `SettingsBlock`
 * parts that draw their own dividers. Without it the section is a plain
 * heading over free content (the /settings index and pages not yet moved).
 */
export function SettingsSection({
  title,
  description,
  actions,
  meta,
  children,
  className,
  id,
  framed = false,
  testId,
  card = false,
  rows,
}: SettingsSectionProps) {
  if (framed) {
    return (
      <section
        aria-labelledby={id}
        data-slot="settings-section"
        data-rows={rows}
        data-testid={testId}
        className={cn(card ? '@container min-w-0' : SETTINGS_SECTION_FRAME, className)}
      >
        <div
          data-slot="settings-section-head"
          className={cn(SETTINGS_SECTION_HEAD, card && 'pb-2')}
        >
          <div className={SETTINGS_SECTION_TITLE}>
            <h2 id={id} className={card ? GROUP_HEADING : 'text-section'}>
              {title}
            </h2>
            {/* The reading measure is the one global rule (globals.css). */}
            {description && (
              <p className="text-dense text-muted-foreground text-pretty">{description}</p>
            )}
            {/* Under the description, aligned with it: beside it, the note
                floated in a middle column that lined up with nothing. */}
            {meta && <div className="mt-1 min-w-0 text-cap text-muted-foreground">{meta}</div>}
          </div>
          {actions && <div className={SETTINGS_SECTION_ACTIONS}>{actions}</div>}
        </div>
        {children != null && (
          <div
            data-slot="settings-section-body"
            className={card ? SETTINGS_CARD_FRAME : SETTINGS_SECTION_BODY}
          >
            {children}
          </div>
        )}
      </section>
    )
  }
  return (
    <section aria-labelledby={id} data-testid={testId} className={cn('space-y-3', className)}>
      <div className="flex min-w-0 flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div className={SETTINGS_SECTION_TITLE}>
          <h2 id={id} className="text-section">
            {title}
          </h2>
          {description && (
            <p className="mt-0.5 text-sm text-muted-foreground text-pretty">{description}</p>
          )}
        </div>
        {actions && <div className={SETTINGS_SECTION_ACTIONS}>{actions}</div>}
      </div>
      {children}
    </section>
  )
}
