'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { ResponsivePopover } from '@/features/shared/components/responsive-popover'
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { ChevronDown, User, Loader2, Check, UserPlus } from 'lucide-react'
import { useTenant } from '@/context/tenant-provider'
import { useMembers } from '@/features/organization/api/use-members'
import { useAssignableMembers } from '../api/use-assignable-members'
import { useSearchQuery } from '@/hooks/use-search-query'
import { initials } from '@/lib/initials'

// Max members to display in dropdown
const MAX_DISPLAY_MEMBERS = 5

export interface AssigneeUser {
  id: string
  name: string
  email?: string
  role?: string
}

interface AssigneeSelectProps {
  /** Current assignee */
  value?: AssigneeUser | null
  /** Called when assignee changes */
  onChange: (user: AssigneeUser | null) => void
  /** Whether the select is disabled */
  disabled?: boolean
  /** Show loading spinner (for external API calls) */
  loading?: boolean
  /** Button size variant */
  size?: 'sm' | 'default'
  /** Button variant */
  variant?: 'outline' | 'ghost'
  /** The full name (or the placeholder) at every width; otherwise the first name, and a phone shows only the icon. */
  showFullName?: boolean
  /** Custom placeholder when no assignee */
  placeholder?: string
  /**
   * The finding being assigned. The list is then the members who can read
   * it (server-side), never every member. Without it (bulk assignment) the
   * server refuses the unreadable ones per finding.
   */
  findingId?: string
  /**
   * A fixed list of the people who may be assigned, when the server's list
   * for one finding does not apply (a pentest finding being written: its
   * campaign's working members). Filtered here by the search box; nothing is
   * fetched. The API still refuses anyone outside the rule.
   */
  members?: { user_id: string; name: string; email?: string; role?: string }[]
  /** The fixed list is loading. */
  membersLoading?: boolean
  /** id of the trigger, for a <Label htmlFor>. */
  id?: string
  /**
   * `inline` (default): the compact trigger of table rows and property rows.
   * `field`: a form field, full width, the name or placeholder always shown.
   */
  layout?: 'inline' | 'field'
  /**
   * Accessible name of the picker, and its sheet title on a phone. By default
   * "Select a person".
   */
  title?: string
}

export function AssigneeSelect({
  value,
  onChange,
  disabled = false,
  loading = false,
  size = 'sm',
  variant = 'outline',
  showFullName = false,
  placeholder,
  findingId,
  members,
  membersLoading = false,
  id,
  layout = 'inline',
  title,
}: AssigneeSelectProps) {
  const field = layout === 'field'
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const { currentTenant } = useTenant()

  // Debounce search to reduce API calls
  const deferredSearch = useSearchQuery(search).term

  // Lazy fetch: only load members when the popover is opened. One finding:
  // the server lists who can read it; bulk: the plain member list.
  const isSearchActive = deferredSearch.length > 0
  const fixed = members !== undefined
  const scoped = Boolean(findingId) && !fixed
  const {
    members: dropdownMembers,
    total: dropdownTotal,
    isLoading: isLoadingDropdown,
  } = useMembers(open && !scoped && !fixed ? currentTenant?.id : undefined, {
    limit: MAX_DISPLAY_MEMBERS,
  })
  const {
    members: searchedMembers,
    total: searchedTotal,
    isLoading: isSearching,
  } = useMembers(open && !scoped && !fixed && isSearchActive ? currentTenant?.id : undefined, {
    search: deferredSearch,
    limit: MAX_DISPLAY_MEMBERS,
  })
  const { members: assignable, isLoading: isLoadingAssignable } = useAssignableMembers(findingId, {
    search: deferredSearch,
    limit: 20,
    enabled: open && scoped,
  })
  const needle = search.trim().toLowerCase()
  const fixedMatches = (members ?? []).filter(
    (m) =>
      !needle ||
      m.name.toLowerCase().includes(needle) ||
      (m.email ?? '').toLowerCase().includes(needle)
  )

  const displayMembers = fixed
    ? fixedMatches
    : scoped
      ? assignable
      : isSearchActive
        ? searchedMembers
        : dropdownMembers
  const totalMembers = fixed
    ? fixedMatches.length
    : scoped
      ? assignable.length
      : isSearchActive
        ? searchedTotal
        : dropdownTotal
  const isLoadingMembers = fixed
    ? membersLoading
    : scoped
      ? isLoadingAssignable
      : isSearchActive
        ? isSearching
        : isLoadingDropdown

  // Check if there are more members than displayed
  const hasMoreMembers = fixed
    ? false
    : scoped
      ? totalMembers >= 20
      : totalMembers > MAX_DISPLAY_MEMBERS

  const handleSelect = (member: { user_id: string; name?: string; email?: string }) => {
    onChange({
      id: member.user_id,
      name: member.name || t('findings.assigneeSelect.unknown', 'Unknown'),
      email: member.email,
    })
    setOpen(false)
    setSearch('')
  }

  const handleUnassign = () => {
    onChange(null)
    setOpen(false)
    setSearch('')
  }

  return (
    // An anchored popover from md up; a bottom sheet on a phone, where the
    // search field does not take focus (no keyboard) until it is tapped.
    <ResponsivePopover
      open={open}
      onOpenChange={(isOpen) => {
        setOpen(isOpen)
        if (!isOpen) setSearch('')
      }}
      title={title ?? t('findings.assigneeSelect.title', 'Select a person')}
      className="w-56"
      trigger={
        <Button
          id={id}
          variant={variant}
          size={size}
          className={
            field
              ? 'w-full justify-start gap-2 font-normal'
              : cn(
                  size === 'sm' ? 'gap-1' : 'gap-2',
                  showFullName && 'max-w-full',
                  // A borderless value among text values: its content, not its
                  // padding, starts at their edge.
                  variant === 'ghost' && size === 'sm' && 'md:-ms-2.5 md:has-[>svg]:-ms-2'
                )
          }
          disabled={disabled || loading}
        >
          {loading && <Loader2 className="h-3 w-3 animate-spin" />}
          {!loading && value ? (
            // Show assignee info - if name is empty (not enriched), show "Assigned" with user icon
            value.name ? (
              <>
                <Avatar className="h-5 w-5">
                  <AvatarFallback className="text-xs">{initials(value.name)}</AvatarFallback>
                </Avatar>
                {/* A person's name: it may end in an ellipsis, the whole name
                    held by its title. */}
                <span
                  data-cut-tooltip
                  title={value.name}
                  // The whole name where it is shown in full (the finding's
                  // properties): its row gives it a line of its own when it
                  // does not fit beside the label; the first name is capped.
                  className={
                    field
                      ? 'min-w-0 flex-1 truncate text-start'
                      : showFullName
                        ? 'min-w-0 truncate'
                        : 'max-w-[80px] truncate'
                  }
                >
                  {showFullName || field ? value.name : value.name.split(' ')[0]}
                </span>
              </>
            ) : (
              // Assigned but name not loaded yet - show placeholder
              <>
                <User className="h-3 w-3" />
                <span className={cn('text-muted-foreground', !showFullName && 'hidden sm:inline')}>
                  {t('findings.assigneeSelect.assigned', 'Assigned')}
                </span>
              </>
            )
          ) : !loading ? (
            <>
              <UserPlus className="h-3 w-3" />
              <span
                className={
                  field
                    ? 'min-w-0 flex-1 truncate text-start text-muted-foreground'
                    : showFullName
                      ? undefined
                      : 'sr-only sm:not-sr-only'
                }
              >
                {placeholder ?? t('findings.assigneeSelect.assign', 'Assign')}
              </span>
            </>
          ) : null}
          {!disabled && <ChevronDown className="h-3 w-3" />}
        </Button>
      }
    >
      <Command shouldFilter={false}>
        <CommandInput
          placeholder={t('findings.assigneeSelect.search', 'Search members...')}
          value={search}
          onValueChange={setSearch}
        />
        <CommandList>
          {isLoadingMembers && (
            <div className="flex items-center justify-center py-4">
              <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
            </div>
          )}
          {!isLoadingMembers && displayMembers.length === 0 && (
            <CommandEmpty>
              {t('findings.assigneeSelect.noMembers', 'No members found.')}
            </CommandEmpty>
          )}
          {!isLoadingMembers && (
            <>
              {value && !search && (
                <>
                  <CommandGroup>
                    <CommandItem onSelect={handleUnassign} className="text-muted-foreground">
                      <User className="me-2 h-4 w-4" />
                      {t('findings.assigneeSelect.unassign', 'Unassign')}
                    </CommandItem>
                  </CommandGroup>
                  <CommandSeparator />
                </>
              )}
              {displayMembers.length > 0 && (
                <CommandGroup
                  heading={
                    hasMoreMembers
                      ? t(
                          'findings.assigneeSelect.teamMembersTotal',
                          'Team Members ({total} total)',
                          {
                            total: totalMembers,
                          }
                        )
                      : t('findings.assigneeSelect.teamMembers', 'Team Members')
                  }
                >
                  {displayMembers.map((member) => (
                    <CommandItem
                      key={member.user_id}
                      value={member.user_id}
                      onSelect={() => handleSelect(member)}
                      className="flex items-center gap-2"
                    >
                      <Avatar className="h-5 w-5 shrink-0">
                        <AvatarFallback className="text-cap">
                          {initials(member.name)}
                        </AvatarFallback>
                      </Avatar>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate">
                            {member.name || t('findings.assigneeSelect.unknown', 'Unknown')}
                          </span>
                          {member.role && (
                            <span className="text-cap text-muted-foreground bg-muted px-1 py-0.5 rounded capitalize shrink-0">
                              {member.role}
                            </span>
                          )}
                        </div>
                        {member.email && (
                          <div className="text-xs text-muted-foreground truncate">
                            {member.email}
                          </div>
                        )}
                      </div>
                      {value?.id === member.user_id && (
                        <Check className="h-4 w-4 text-primary shrink-0" />
                      )}
                    </CommandItem>
                  ))}
                </CommandGroup>
              )}
              {hasMoreMembers && (
                <div className="px-2 py-1.5 text-xs text-muted-foreground text-center">
                  {t('findings.assigneeSelect.typeToSearch', 'Type to search for more members')}
                </div>
              )}
            </>
          )}
        </CommandList>
      </Command>
    </ResponsivePopover>
  )
}
