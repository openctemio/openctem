import type { ReactNode } from 'react'

/** Label and value rows; the value column starts at one place. */
export function Facts({ children }: { children: ReactNode }) {
  return <dl className="bg-card divide-y rounded-lg border">{children}</dl>
}

export function FactRow({
  label,
  detail,
  children,
}: {
  label: ReactNode
  detail?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 px-4 py-3">
      <dt className="min-w-0 text-sm">
        {label}
        {detail && <span className="text-muted-foreground block text-xs">{detail}</span>}
      </dt>
      <dd className="min-w-0 text-sm font-medium tabular-nums">{children}</dd>
    </div>
  )
}
