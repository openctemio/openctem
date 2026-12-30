'use client'

import { useState } from 'react'
import { Check, ChevronsUpDown } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  Command,
  CommandEmpty,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { useTranslation } from '@/context/i18n-provider'
import { ResponsivePopover } from '@/features/shared/components/responsive-popover'
import { cn } from '@/lib/utils'

import { lastOpenedFirst, readLastOrganization } from '../lib/last-organization'

/** A search field from this many organizations on, as on the selection page. */
const SEARCH_THRESHOLD = 6
/** Rows shown before the person types. */
const SHOWN = 8

export interface ChooserOrganization {
  id: string
  name: string
  slug: string
  organization_suspended?: boolean
  blocked_reason?: string
  deletion_due_at?: string
}

/** Why an organization refused to open, once it has been tried. */
export type ChooserNote = 'sso' | 'mfa'

export interface OrganizationChooserProps {
  organizations: ChooserOrganization[]
  /** The organization the field shows. */
  value: string
  /** The organization the session is in. */
  currentId: string | null
  onChange: (id: string) => void
  notes?: Record<string, ChooserNote | undefined>
  disabled?: boolean
  /** Shown when the list has not loaded yet. */
  fallbackName?: string
}

const closed = (o: ChooserOrganization) =>
  !!(o.organization_suspended || o.blocked_reason || o.deletion_due_at)

function Mark({ name }: { name: string }) {
  const letters = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => [...w][0])
    .join('')
    .toUpperCase()
  return (
    <span
      aria-hidden
      className="bg-surface-sunken text-cap flex size-6 shrink-0 items-center justify-center rounded-sm"
    >
      {letters}
    </span>
  )
}

/**
 * The organization a page acts in, changeable in place: the consent page of an
 * AI application and the page that takes a terminal's code. With one
 * organization it is only its name. Below 768 px the list is a bottom sheet.
 */
export function OrganizationChooser({
  organizations,
  value,
  currentId,
  onChange,
  notes = {},
  disabled = false,
  fallbackName = '',
}: OrganizationChooserProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const shown = organizations.find((o) => o.id === value)
  const name = shown?.name ?? fallbackName
  const label = t('org.chooser.label', 'Organization')

  if (organizations.length <= 1) {
    return (
      <div className="flex min-w-0 items-center gap-2.5">
        <Mark name={name} />
        <span className="text-body truncate font-medium" title={name}>
          {name}
        </span>
      </div>
    )
  }

  // The last opened first, then the server's order; closed ones last.
  const last = lastOpenedFirst(organizations, open ? readLastOrganization() : null)
  const ordered = [...last.filter((o) => !closed(o)), ...last.filter(closed)]
  const q = query.trim().toLowerCase()
  const found = q
    ? ordered.filter((o) => o.name.toLowerCase().includes(q) || o.slug.toLowerCase().includes(q))
    : ordered
  const rows = q ? found : found.slice(0, SHOWN)
  const more = found.length - rows.length

  const note = (o: ChooserOrganization) => {
    if (o.organization_suspended) return t('auth.selectTenant.suspended', 'Suspended')
    if (closed(o)) return t('org.chooser.closed', 'Cannot be opened')
    if (notes[o.id] === 'sso') return t('org.chooser.sso', 'Sign in through the organization')
    if (notes[o.id] === 'mfa') return t('org.chooser.mfa', 'Needs two-factor sign-in')
    if (o.id === currentId) return t('org.chooser.openNow', 'Open now')
    return null
  }

  return (
    <ResponsivePopover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setQuery('')
      }}
      title={label}
      align="start"
      className="w-(--radix-popover-trigger-width)"
      trigger={
        <Button
          type="button"
          variant="outline"
          className="w-full min-w-0 justify-start"
          aria-label={label}
          aria-haspopup="listbox"
          disabled={disabled}
        >
          <Mark name={name} />
          <span className="min-w-0 flex-1 truncate text-start" title={name}>
            {name}
          </span>
          <ChevronsUpDown aria-hidden className="size-4 shrink-0 opacity-60" />
        </Button>
      }
    >
      <Command shouldFilter={false} label={label}>
        {organizations.length > SEARCH_THRESHOLD && (
          <CommandInput
            value={query}
            onValueChange={setQuery}
            placeholder={t(
              'org.chooser.search',
              '{n, plural, one {Search # organization} other {Search # organizations}}',
              {
                n: organizations.length,
              }
            )}
          />
        )}
        <CommandList>
          {rows.map((o) => {
            const sub = note(o)
            return (
              <CommandItem
                key={o.id}
                value={o.id}
                disabled={closed(o)}
                onSelect={() => {
                  setOpen(false)
                  setQuery('')
                  onChange(o.id)
                }}
                className={cn('min-w-0 gap-2.5', o.id === value && 'bg-sel')}
              >
                <Mark name={o.name} />
                <span className="flex min-w-0 flex-1 flex-col">
                  <span className="text-body truncate font-medium" title={o.name}>
                    {o.name}
                  </span>
                  {sub && <span className="text-cap text-muted-foreground truncate">{sub}</span>}
                </span>
                {o.id === value && <Check aria-hidden className="size-4 shrink-0" />}
              </CommandItem>
            )
          })}
          <CommandEmpty className="text-muted-foreground px-2 py-4">
            {t('auth.selectTenant.noMatch', 'No organizations match “{query}”', { query })}
          </CommandEmpty>
        </CommandList>
        {more > 0 && (
          <p className="text-cap text-muted-foreground border-t px-3 py-2">
            {t('org.chooser.more', '{n} more, type to find them', { n: more })}
          </p>
        )}
      </Command>
    </ResponsivePopover>
  )
}
