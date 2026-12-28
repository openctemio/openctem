import type { ReactNode } from 'react'

import { PropertyRow, PropertyRows } from '@/features/shared/components/detail/property-list'

/** Figures of one piece of work, each with a line that explains it. */
export function Facts({ children }: { children: ReactNode }) {
  return (
    <div className="bg-card rounded-lg border px-4 py-2">
      <PropertyRows columns="one">{children}</PropertyRows>
    </div>
  )
}

export function FactRow({
  label,
  detail,
  action,
  children,
}: {
  label: ReactNode
  detail?: ReactNode
  /** What to do with the figure: at the end of the row, under the line on a phone. */
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <PropertyRow
      label={label}
      className="py-2 md:grid-cols-[16rem_minmax(0,1fr)] md:items-baseline"
    >
      <div className="flex min-w-0 flex-col gap-2 max-md:items-end md:flex-row md:items-center md:justify-between">
        <div>
          <span className="font-medium tabular-nums">{children}</span>
          {detail && <span className="text-muted-foreground block text-xs">{detail}</span>}
        </div>
        {action}
      </div>
    </PropertyRow>
  )
}
