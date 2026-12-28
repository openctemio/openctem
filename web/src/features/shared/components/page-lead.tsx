'use client'

import * as React from 'react'
import { Info } from 'lucide-react'
import { IconButton } from '@/components/ui/icon-button'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

/**
 * The first row under a page's title and tabs: what this page holds, in one
 * line. Every page of a family (the tabs of one section) has it, at the same
 * place and height, so the search row under it never moves when a person
 * switches between them (docs/ui-style-contract.md, "Pages hold still").
 *
 * - `title` and `count`: the list's name and its one `ListCount`. Leave
 *   `title` out for a page that holds no list; `state` is then the row's
 *   sentence and is drawn on a phone too.
 * - `state`: one short fact after the count ("12 without an owner"). After a
 *   list's name it moves behind the info button on a phone. Leave it out when
 *   the page has nothing true to say; never fill it.
 * - `help`: the longer explanation, behind the info button.
 * - `status`: late news ("Showing the last known data"). It takes the place
 *   of `state` while it holds, so no row is added.
 * - `viewOnly`: the person may read but not change this page. The sentence
 *   says so and what it replaces goes behind the info button.
 * - `start`: more after these (`ListViewChanged`).
 * - `children`: the list's actions at the row's end, a view switch last.
 *
 * The row is always one control high; only text enlarged by the reader wraps.
 */
export interface PageLeadProps {
  title?: React.ReactNode
  count?: React.ReactNode
  state?: React.ReactNode
  help?: React.ReactNode
  status?: React.ReactNode
  viewOnly?: boolean | string
  start?: React.ReactNode
  children?: React.ReactNode
  className?: string
  /** A test id for the list's name. */
  titleTestId?: string
  ref?: React.Ref<HTMLDivElement>
  'data-testid'?: string
}

export function PageLead({
  title,
  count: amount,
  state,
  help,
  status,
  viewOnly,
  start,
  children,
  className,
  titleTestId,
  ref,
  'data-testid': testId,
}: PageLeadProps) {
  const { t } = useTranslation()
  const named = title != null
  const viewOnlyText =
    typeof viewOnly === 'string'
      ? viewOnly
      : viewOnly
        ? t('common.lead.viewOnly', 'View only. An administrator can change this.')
        : undefined
  const sentence = status ?? viewOnlyText ?? state
  // What the sentence replaced is still one tap away.
  const replaced = sentence !== state ? state : undefined
  const behindInfo = help != null || replaced != null
  // On a phone a named row has room for the name and the count only.
  const stateFolds = named && sentence != null
  return (
    <div
      ref={ref}
      data-slot="page-lead"
      data-testid={testId}
      className={cn('flex min-h-control items-center gap-2 max-md:min-h-control-touch', className)}
    >
      <div data-slot="page-lead-start" className="flex min-w-0 items-center gap-3 max-md:gap-2">
        {named && (
          <h2
            data-testid={titleTestId}
            data-cut-tooltip=""
            className="min-w-0 truncate text-section"
            title={typeof title === 'string' ? title : undefined}
          >
            {title}
          </h2>
        )}
        {amount}
        {sentence != null && (
          <div
            data-slot="page-lead-state"
            role={status != null ? 'status' : undefined}
            className={cn(
              // One line where it fits: the reading measure is for paragraphs.
              'min-w-0 max-w-none text-read text-muted-foreground',
              // After a name the sentence gives way before the name does.
              stateFolds && 'truncate max-md:hidden'
            )}
          >
            {sentence}
          </div>
        )}
        {(behindInfo || stateFolds) && (
          <Popover>
            <PopoverTrigger asChild>
              <IconButton
                variant="ghost"
                data-slot="page-lead-info"
                label={t('common.lead.about', 'About this page')}
                className={cn('shrink-0', !behindInfo && 'md:hidden')}
              >
                <Info aria-hidden="true" />
              </IconButton>
            </PopoverTrigger>
            <PopoverContent className="space-y-2 text-read">
              {stateFolds && <div className="md:hidden">{sentence}</div>}
              {replaced != null && <div>{replaced}</div>}
              {help != null && <div>{help}</div>}
            </PopoverContent>
          </Popover>
        )}
        {start}
      </div>
      {children ? (
        <div data-slot="page-lead-end" className="ms-auto flex shrink-0 items-center gap-2">
          {children}
        </div>
      ) : null}
    </div>
  )
}
