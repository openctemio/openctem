'use client'

import { useId, useState } from 'react'

import { Button } from '@/components/ui/button'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

import type { Installation } from '../lib/installation'

export interface ListedApplication<Id extends string> {
  id: Id
  name: string
  /** It calls this installation from the internet, not from the person's computer. */
  fromInternet: boolean
}

/**
 * The applications in two groups, by where they call from. On a phone only
 * the chosen one of the first group shows, until the person asks for the rest.
 */
export function ApplicationList<Id extends string>({
  applications,
  value,
  onChange,
  limit,
}: {
  applications: ListedApplication<Id>[]
  value: Id
  onChange: (id: Id) => void
  /** What an application that calls from the internet lacks here. */
  limit?: Installation['unreachable'] | 'certificate'
}) {
  const { t } = useTranslation()
  const id = useId()
  const [all, setAll] = useState(false)
  const why =
    limit &&
    {
      internal: t('mcp.internet.internal', 'Cannot reach this internal address.'),
      port: t('mcp.internet.port', 'Works only on port 443.'),
      certificate: t(
        'mcp.internet.certificate',
        'Needs a certificate that browsers trust everywhere.'
      ),
    }[limit]

  const option = (a: ListedApplication<Id>) => (
    <label
      key={a.id}
      htmlFor={`${id}-${a.id}`}
      className={cn(
        'flex min-h-8 cursor-pointer items-center gap-2.5 rounded-md px-2 text-sm max-md:min-h-11',
        value === a.id ? 'bg-muted font-medium' : 'hover:bg-muted/50',
        a.fromInternet && why && 'text-muted-foreground',
        !a.fromInternet && !all && value !== a.id && 'max-md:hidden'
      )}
    >
      <RadioGroupItem
        id={`${id}-${a.id}`}
        value={a.id}
        aria-describedby={a.fromInternet && why ? `${id}-why` : undefined}
      />
      {a.name}
    </label>
  )

  return (
    <RadioGroup
      value={value}
      onValueChange={(v) => {
        onChange(v as Id)
        setAll(false)
      }}
      aria-label={t('mcp.setup.application', 'Which application do you use?')}
      className="gap-4"
    >
      <div className="space-y-1">
        <h3 className="px-2 text-sm font-semibold">
          {t('mcp.setup.onComputer', 'Runs on your computer')}
        </h3>
        {applications.filter((a) => !a.fromInternet).map(option)}
        {!all && (
          <Button
            type="button"
            variant="link"
            size="inline"
            className="mx-2 md:hidden"
            onClick={() => setAll(true)}
          >
            {t('mcp.setup.other', 'Another application')}
          </Button>
        )}
      </div>
      <div className="space-y-1 border-t pt-4">
        <h3 className="px-2 text-sm font-semibold">
          {t('mcp.setup.fromInternet', 'Calls from the internet')}
        </h3>
        {applications.filter((a) => a.fromInternet).map(option)}
        {why && (
          <p id={`${id}-why`} className="text-muted-foreground px-2 text-xs">
            {why}
          </p>
        )}
      </div>
    </RadioGroup>
  )
}
