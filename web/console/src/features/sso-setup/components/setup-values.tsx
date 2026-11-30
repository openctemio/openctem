'use client'

import type { ReactNode } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

export interface SetupValue {
  label: string
  /** Empty (or null) reads "Not set". */
  value: ReactNode
  /** An identifier, address or certificate detail: shown in mono. */
  mono?: boolean
}

/**
 * Saved values shown as text, for an administrator who cannot change them
 * (and for a summary of what an import filled in): never an empty field that
 * looks editable. A missing value reads "Not set".
 */
export function SetupValues({ values, className }: { values: SetupValue[]; className?: string }) {
  const { t } = useTranslation()
  return (
    <dl
      className={cn(
        'grid gap-x-4 gap-y-2 text-body sm:grid-cols-[minmax(8rem,auto)_minmax(0,1fr)]',
        className
      )}
    >
      {values.map((v) => {
        const empty = v.value === null || v.value === undefined || v.value === ''
        return (
          <div key={v.label} className="contents">
            <dt className="text-muted-foreground">{v.label}</dt>
            <dd
              className={cn(
                'min-w-0 break-words',
                empty && 'text-muted-foreground',
                v.mono && !empty && 'font-mono text-code'
              )}
            >
              {empty ? t('admin.ssoSetup.notSet', 'Not set') : v.value}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
