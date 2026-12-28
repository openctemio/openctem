/**
 * Values under their labels in one frame, a row each: values to read or copy
 * into something else. The value takes the width of the row and keeps what
 * belongs to it (a copy button) right behind it, at the end on a phone.
 */
import * as React from 'react'

export interface LabelledRow {
  key: string
  label: string
  value: React.ReactNode
}

export function LabelledRows({ rows }: { rows: LabelledRow[] }) {
  return (
    <dl data-slot="labelled-rows" className="divide-y rounded-md border">
      {rows.map((r) => (
        <div key={r.key} className="px-3 py-2">
          <dt className="text-muted-foreground text-xs">{r.label}</dt>
          <dd className="flex min-h-7 items-center gap-1 max-md:justify-between">{r.value}</dd>
        </div>
      ))}
    </dl>
  )
}
