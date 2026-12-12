'use client'

import { useState } from 'react'
import { Check, ChevronDown, Loader2, PenLine, User, UserPlus } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { useMembers } from '@/features/organization/api/use-members'
import { ResponsivePopover } from '@/features/shared/components/responsive-popover'
import { useSearchQuery } from '@/hooks/use-search-query'

/** Members listed before a search narrows them. */
const MAX_MEMBERS = 5

export interface ControlOwnerPickerProps {
  /** id of the trigger, for a <Label htmlFor>. */
  id?: string
  /** The owner as stored: a name, whether or not it is a member's. */
  value: string
  onChange: (owner: string) => void
  disabled?: boolean
}

/**
 * The owner of a control. The stored value is a name (text), and owners
 * outside the organization exist: the picker lists the members to choose from
 * and also takes a typed name as it is. A stored name that matches no member
 * is shown and kept, never dropped.
 */
export function ControlOwnerPicker({ id, value, onChange, disabled }: ControlOwnerPickerProps) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const term = useSearchQuery(search).term
  const { members, isLoading } = useMembers(open ? currentTenant?.id : undefined, {
    search: term || undefined,
    limit: MAX_MEMBERS,
  })

  const typed = search.trim()
  const names = members
    .map((m) => ({ key: m.user_id, name: (m.name || m.email || '').trim(), email: m.email }))
    .filter((m) => m.name !== '')
  // Offered as it is typed, unless it is exactly a listed member's name.
  const offerTyped =
    typed !== '' && !names.some((m) => m.name.toLowerCase() === typed.toLowerCase())

  const choose = (owner: string) => {
    onChange(owner)
    setOpen(false)
    setSearch('')
  }

  return (
    <ResponsivePopover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setSearch('')
      }}
      title={t('scoping.compliance.owner.title', 'Choose an owner')}
      className="w-72"
      trigger={
        <Button
          id={id}
          type="button"
          variant="outline"
          className="w-full justify-start gap-2 font-normal"
          disabled={disabled}
        >
          {value ? <User aria-hidden /> : <UserPlus aria-hidden />}
          <span
            className={
              value
                ? 'min-w-0 flex-1 truncate text-start'
                : 'min-w-0 flex-1 truncate text-start text-muted-foreground'
            }
            title={value || undefined}
          >
            {value || t('scoping.compliance.owner.placeholder', 'Choose a member or type a name')}
          </span>
          <ChevronDown aria-hidden />
        </Button>
      }
    >
      <Command shouldFilter={false}>
        <CommandInput
          placeholder={t('scoping.compliance.owner.search', 'Search members or type a name')}
          value={search}
          onValueChange={setSearch}
        />
        <CommandList>
          {isLoading && (
            <div className="flex items-center justify-center py-4">
              <Loader2 className="size-4 animate-spin text-muted-foreground" aria-hidden />
            </div>
          )}
          {!isLoading && names.length === 0 && !offerTyped && (
            <CommandEmpty>
              {t('scoping.compliance.owner.noMembers', 'No members found. Type a name to use it.')}
            </CommandEmpty>
          )}
          {offerTyped && (
            <CommandGroup>
              <CommandItem value={`typed:${typed}`} onSelect={() => choose(typed)}>
                <PenLine aria-hidden />
                <span className="min-w-0 truncate">
                  {t('scoping.compliance.owner.useTyped', 'Use "{name}"', { name: typed })}
                </span>
              </CommandItem>
            </CommandGroup>
          )}
          {!isLoading && names.length > 0 && (
            <CommandGroup heading={t('scoping.compliance.owner.members', 'Members')}>
              {names.map((m) => (
                <CommandItem key={m.key} value={`member:${m.key}`} onSelect={() => choose(m.name)}>
                  <User aria-hidden />
                  <span className="flex min-w-0 flex-col">
                    <span className="truncate">{m.name}</span>
                    {m.email && m.email !== m.name && (
                      <span className="truncate text-cap text-muted-foreground">{m.email}</span>
                    )}
                  </span>
                  {m.name === value && <Check className="ms-auto" aria-hidden />}
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          {value && typed === '' && (
            <>
              <CommandSeparator />
              <CommandGroup>
                <CommandItem
                  value="clear"
                  onSelect={() => choose('')}
                  className="text-muted-foreground"
                >
                  {t('scoping.compliance.owner.remove', 'Remove the owner')}
                </CommandItem>
              </CommandGroup>
            </>
          )}
        </CommandList>
      </Command>
    </ResponsivePopover>
  )
}
