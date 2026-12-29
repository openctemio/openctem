'use client'

/**
 * The asset group's business unit: chips for the organization's own units
 * (GET /business-units), never a built-in list, plus free text. With no unit
 * yet it says so and links to where units are created. A unit sets the
 * criticality of the group's assets, so without the permission for priority
 * rules the field only shows it (the server refuses the change).
 */

import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { useBusinessUnitNames } from '@/features/business-units/api/use-business-units'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'

interface BusinessUnitFieldProps {
  value: string
  onChange: (value: string) => void
  disabled?: boolean
  /** id of the typed field, for the caller's `<Label htmlFor>`. */
  id?: string
  /** How many unit chips to show (the rest are reachable by typing). */
  max?: number
}

export function BusinessUnitField({
  value,
  onChange,
  disabled,
  id,
  max = 8,
}: BusinessUnitFieldProps) {
  const { t } = useTranslation()
  const canChange = useHasPermission(Permission.PriorityRulesWrite)
  const { data, isLoading, error } = useBusinessUnitNames()
  const units = (data?.data ?? []).map((u) => u.name)
  const shown = units.slice(0, max)
  const isUnit = units.includes(value)

  if (!canChange) {
    return (
      <div className="space-y-2">
        <Input id={id} value={value} placeholder="-" readOnly aria-describedby={`${id}-locked`} />
        <p id={`${id}-locked`} className="text-xs text-muted-foreground">
          {t(
            'assets.groups.bu.locked',
            'You need the permission to manage priority rules to change this.'
          )}
        </p>
      </div>
    )
  }

  return (
    <div className="space-y-2">
      {shown.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {shown.map((bu) => (
            <Badge
              key={bu}
              variant={value === bu ? 'default' : 'outline'}
              className={cn(
                'cursor-pointer text-xs transition-colors',
                value === bu ? '' : 'hover:bg-muted',
                disabled && 'pointer-events-none opacity-50'
              )}
              onClick={() => onChange(value === bu ? '' : bu)}
            >
              {bu}
            </Badge>
          ))}
        </div>
      ) : !isLoading && !error ? (
        <p className="text-xs text-muted-foreground">
          {t('assets.groups.bu.none', 'No business units yet.')}{' '}
          <Link href="/business-units" className="underline underline-offset-2">
            {t('assets.groups.bu.create', 'Create one')}
          </Link>
        </p>
      ) : null}
      <Input
        id={id}
        placeholder={t('assets.groups.bu.custom', 'Or type a business unit…')}
        value={isUnit ? '' : value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
      />
    </div>
  )
}
