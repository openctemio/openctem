'use client'

/** A day, picked from the product's calendar and written as the viewer writes dates. */

import { useState } from 'react'
import { CalendarDays, X } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Calendar } from '@/components/ui/calendar'
import { Label } from '@/components/ui/label'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useTranslation } from '@/context/i18n-provider'
import { formatDate } from '@/lib/app-locale'

const toIso = (d: Date) =>
  [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, '0')).join('-')

/** `value` is YYYY-MM-DD, or '' for none. */
export function ExpiryDateField({
  id,
  label,
  value,
  onChange,
}: {
  id: string
  label: string
  value: string
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  // Noon: the day stays the same in every time zone.
  const selected = value ? new Date(`${value}T12:00:00`) : undefined
  const thisYear = new Date().getFullYear()

  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <div className="flex items-center gap-2">
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <Button
              id={id}
              type="button"
              variant="outline"
              className="w-field-short min-w-44 justify-between"
            >
              {selected ? formatDate(selected) : t('settings.ssoSetup.pickDate', 'Pick a date')}
              <CalendarDays className="size-4" aria-hidden />
            </Button>
          </PopoverTrigger>
          <PopoverContent className="w-auto p-0">
            <Calendar
              mode="single"
              captionLayout="dropdown"
              startMonth={new Date(thisYear, 0)}
              endMonth={new Date(thisYear + 3, 11)}
              defaultMonth={selected}
              selected={selected}
              onSelect={(d) => {
                onChange(d ? toIso(d) : '')
                setOpen(false)
              }}
              autoFocus
            />
          </PopoverContent>
        </Popover>
        {value && (
          <Button type="button" variant="ghost" size="icon" onClick={() => onChange('')}>
            <X className="size-4" aria-hidden />
            <span className="sr-only">{t('settings.ssoSetup.clearDate', 'Clear the date')}</span>
          </Button>
        )}
      </div>
    </div>
  )
}
