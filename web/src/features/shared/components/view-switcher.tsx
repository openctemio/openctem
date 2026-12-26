'use client'

import type { LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

export interface ViewOption<T extends string> {
  value: T
  label: string
  /** Without one the name itself is shown. */
  icon?: LucideIcon
}

/**
 * Switches how the same data is shown (list / categories, table / board).
 * One look everywhere: an icon segment, the active view pressed, the name in
 * a tooltip and as the accessible label. Keep the chosen view in the URL.
 * Views with no icon of their own (Write / Preview) show their names.
 */
export function ViewSwitcher<T extends string>({
  options,
  value,
  onChange,
  className,
}: {
  options: ReadonlyArray<ViewOption<T>>
  value: T
  onChange: (value: T) => void
  className?: string
}) {
  const { t } = useTranslation()
  return (
    <div
      role="group"
      data-slot="view-switcher"
      aria-label={t('common.viewSwitcher.label', 'View')}
      className={cn(
        'flex h-control shrink-0 items-center gap-0.5 rounded-md border p-0.5 max-md:h-control-touch',
        className
      )}
    >
      {options.map(({ value: v, label, icon: Icon }) =>
        Icon ? (
          <Tooltip key={v}>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant={value === v ? 'secondary' : 'ghost'}
                size="icon-seg"

                aria-label={label}
                aria-pressed={value === v}
                onClick={() => onChange(v)}
              >
                <Icon className="h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent>{label}</TooltipContent>
          </Tooltip>
        ) : (
          <Button
            key={v}
            type="button"
            variant={value === v ? 'secondary' : 'ghost'}
            size="sm"
            className="h-full px-2.5"
            aria-pressed={value === v}
            onClick={() => onChange(v)}
          >
            {label}
          </Button>
        )
      )}
    </div>
  )
}
