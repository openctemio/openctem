/**
 * Asset Group Select Component
 *
 * A reusable dropdown select for choosing an asset group.
 * Fetches asset groups from API and handles loading states.
 */

'use client'

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useAllAssetGroups } from '../hooks/use-asset-groups'

interface AssetGroupSelectProps {
  /** Id of the select trigger, for a `<Label htmlFor>`. */
  id?: string
  value: string
  onValueChange: (value: string) => void
  placeholder?: string
  disabled?: boolean
  required?: boolean
  /** Adds a first choice meaning "no group" (value ""), with this label. */
  anyLabel?: string
}

const ANY = '__any__'

export function AssetGroupSelect({
  id,
  value,
  onValueChange,
  placeholder,
  disabled = false,
  required = false,
  anyLabel,
}: AssetGroupSelectProps) {
  const { t } = useTranslation()
  const { data: assetGroups, isLoading } = useAllAssetGroups()

  if (isLoading) {
    return <Skeleton className="h-10 w-full" />
  }

  const groups = assetGroups ?? []

  return (
    <Select
      value={anyLabel && !value ? ANY : value}
      onValueChange={(v) => onValueChange(v === ANY ? '' : v)}
      disabled={disabled}
      required={required}
    >
      <SelectTrigger id={id}>
        <SelectValue
          placeholder={placeholder ?? t('assetGroups.select.placeholder', 'Select group')}
        />
      </SelectTrigger>
      <SelectContent>
        {anyLabel && <SelectItem value={ANY}>{anyLabel}</SelectItem>}
        {groups.length === 0 ? (
          <div className="py-2 px-3 text-sm text-muted-foreground">
            {t('assetGroups.empty.title', 'No asset groups found')}
          </div>
        ) : (
          groups.map((group) => (
            <SelectItem key={group.id} value={group.id}>
              {group.name}
            </SelectItem>
          ))
        )}
      </SelectContent>
    </Select>
  )
}
