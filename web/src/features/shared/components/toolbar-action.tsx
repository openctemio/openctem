'use client'

import type { LucideIcon } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

/**
 * A labelled action at the end of a list toolbar (Export CSV). Below a 42rem
 * toolbar (a phone) it is an icon: its name stays the accessible name and
 * shows in a tooltip, so the end actions keep to about 40% of the phone
 * toolbar's second line and the filter tokens keep their room
 * (web/docs/ui-style-contract.md, list state).
 *
 * `primary` is the list's add action ("+ Prove a domain"): the filled
 * button at the end of the toolbar, before Display. It opens the list's add
 * surface (a `FormDialog`: a dialog on a wide screen, a bottom sheet on a
 * phone) with labelled fields. A list never draws an add field of its own
 * beside or above its search: one text field per toolbar, the search
 * (layout matrix `toolbarFields`, `unlabelledField`).
 */
export function ToolbarAction({
  icon: Icon,
  label,
  onClick,
  disabled,
  primary = false,
}: {
  icon: LucideIcon
  label: string
  onClick: () => void
  disabled?: boolean
  /** The list's add action: the filled (primary) button. */
  primary?: boolean
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          variant={primary ? 'default' : 'outline'}
          size="sm"
          iconOnlyBelow="@2xl/toolbar"
          data-slot="toolbar-action"
          data-primary={primary || undefined}
          onClick={onClick}
          disabled={disabled}
        >
          <Icon className="h-4 w-4 @2xl/toolbar:me-2" aria-hidden />
          <span className="sr-only @2xl/toolbar:not-sr-only">{label}</span>
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  )
}
