'use client'

import * as React from 'react'

import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

type IconSize = 'icon' | 'icon-sm' | 'icon-seg' | 'xs'

export type IconButtonProps = Omit<
  React.ComponentProps<typeof Button>,
  'aria-label' | 'aria-labelledby' | 'size' | 'title'
> & {
  /**
   * What the button does, in plain words ("Close", "Refresh", "Remove
   * {name}"), already translated. It is the button's accessible name and the
   * text of its tooltip: one string, so the two never differ.
   */
  label: string
  size?: IconSize
  /** Show the label as a tooltip on hover and keyboard focus (default true). */
  tooltip?: boolean
  tooltipSide?: React.ComponentProps<typeof TooltipContent>['side']
}

/**
 * A button that shows only an icon. A screen reader reads nothing from an
 * icon, and a tooltip is only a description (and only while it is open), so
 * the name is required here: `label` becomes `aria-label` and the tooltip.
 * `src/lib/__tests__/a11y-controls-ratchet.test.ts` fails an icon-only
 * `<Button>` or `<button>` without a name anywhere else.
 */
function IconButton({
  label,
  size = 'icon',
  tooltip = true,
  tooltipSide,
  children,
  ...props
}: IconButtonProps) {
  const button = (
    <Button size={size} aria-label={label} {...props}>
      {children}
    </Button>
  )
  // A disabled button takes no pointer or focus: its tooltip could never open.
  if (!tooltip || props.disabled) return button
  return (
    <Tooltip>
      <TooltipTrigger asChild>{button}</TooltipTrigger>
      <TooltipContent side={tooltipSide}>{label}</TooltipContent>
    </Tooltip>
  )
}

export { IconButton }
