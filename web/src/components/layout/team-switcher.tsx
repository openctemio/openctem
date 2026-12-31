'use client'

/**
 * Organization context row (sidebar header).
 *
 * Names the current organization. Clicking it always opens the
 * organization card (org-card.tsx): role, member count, ID, the API keys link,
 * and, when there is a choice, the other organizations and "Create
 * organization". The chevron only shows when there is something to do
 * (switch or create); the card itself is informative and opens regardless.
 *
 * ⌘⇧1-9 / Ctrl+Shift+1-9 switch to the n-th organization.
 */

import * as React from 'react'
import { devLog } from '@/lib/logger'
import { useRouter } from 'next/navigation'
import { ChevronsUpDown, Plus, Loader2 } from 'lucide-react'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTenant } from '@/context/tenant-provider'
import { useBootstrapContextSafe } from '@/context/bootstrap-provider'
import { useTranslation } from '@/context/i18n-provider'
import { heldByUnsavedChanges } from '@/hooks/use-unsaved-changes-guard'
import { hasUnsavedInput } from '@/lib/unsaved-input'
import { twoFactorSetupHref } from '@/lib/auth/refresh-failure'
import { navigateAfterSessionChange } from '@/lib/session-navigation'
import { cn } from '@/lib/utils'
import { DecorativeText } from '@/components/ui/decorative-text'
import {
  SIDEBAR_CHIP_CLASS,
  SIDEBAR_CONTEXT_ROW_CLASS,
  SIDEBAR_TRAILING_SLOT_CLASS,
} from './sidebar-brand'
import { toast } from 'sonner'
import { authErrorText } from '@/features/auth/lib/auth-error-codes'
import { useCanCreateOrganization } from '@/features/auth/hooks/use-can-create-organization'
import { useSettingsNav } from '@/hooks/use-settings-nav'
import { useDisplayUser } from '@/hooks/use-display-user'
import dynamic from 'next/dynamic'
import { orgInitials } from './org-initials'
import type { OrgCardOrganization } from './org-card'
import { loadPart } from '@/lib/deployment-skew'

// The organization card (member counts, invitations, search) is the popover's
// content: it loads when the popover first opens, not with every page.
const OrgCard = dynamic(
  () => loadPart(() => import('./org-card').then((m) => m.OrgCardWithMembers)),
  {
    ssr: false,
    loading: () => <div className="h-40" aria-hidden />,
  }
)

const CREATE_ORGANIZATION_URL = '/settings/tenant/create'

function isClipboardTextarea(target: EventTarget | null): boolean {
  return target instanceof HTMLTextAreaElement && target.getAttribute('aria-hidden') === 'true'
}

export function TeamSwitcher() {
  const router = useRouter()
  const { t } = useTranslation()
  const { canCreate } = useCanCreateOrganization()
  const { isMobile } = useSidebar()
  const { setOpenMobile } = useSidebarActions()
  const { currentTenant, tenants, isLoading, isSwitching, switchTeam, error, loadTenants } =
    useTenant()
  const { isBootstrapped } = useBootstrapContextSafe()
  const user = useDisplayUser()
  const settingsNav = useSettingsNav()

  // Disable switching while an API call or bootstrap is in progress
  const isTransitioning = isSwitching || !isBootstrapped

  const [isOpen, setIsOpen] = React.useState(false)

  // The settings pages the card links to, when the user may open them (the
  // same permission/module decision as the settings rail).
  const { membersLink, apiKeysLink } = React.useMemo(() => {
    const items = settingsNav.flatMap((g) => g.items)
    const link = (id: string) => {
      const item = items.find((i) => i.id === id)
      return item ? { label: item.label, url: item.url } : undefined
    }
    return { membersLink: link('members'), apiKeysLink: link('api-keys') }
  }, [settingsNav])

  // The organizations to list. If the API returned none but we know the
  // current one (from the cookie), list that.
  const organizations = React.useMemo<OrgCardOrganization[]>(() => {
    if (tenants.length > 0) {
      const rows = tenants.map((o) => ({
        id: o.id,
        name: o.name,
        role: o.role,
        external: o.kind === 'external',
        accessExpiresAt: o.access_expires_at,
        blockedReason: o.blocked_reason,
        organizationSuspended: o.organization_suspended === true,
      }))
      // A suspended organization is listed last, as in the sign-in picker
      // (the current one keeps its place: it is the one open now).
      const last = (o: OrgCardOrganization) => o.organizationSuspended && o.id !== currentTenant?.id
      return [...rows.filter((o) => !last(o)), ...rows.filter(last)]
    }
    if (currentTenant) {
      return [
        {
          id: currentTenant.id,
          name: currentTenant.name || currentTenant.slug,
          role: currentTenant.role,
        },
      ]
    }
    return []
  }, [tenants, currentTenant])

  React.useEffect(() => {
    if (error) devLog.error('[TeamSwitcher] Error fetching tenants:', error)
  }, [error])

  const switchTo = React.useCallback(
    async (tenantId: string) => {
      if (isTransitioning) return
      const target = organizations.find((o) => o.id === tenantId)
      // Not offered (the row is disabled); the API refuses it in any case.
      if (target?.organizationSuspended && target.id !== currentTenant?.id) return
      try {
        await switchTeam(tenantId)
        setIsOpen(false)
        toast.success(t('org.switched', 'Switched to {name}', { name: target?.name ?? '' }))
      } catch (err) {
        const code = (err as { code?: unknown } | null)?.code as string | undefined
        // The organization asks for two-factor: set it up there, then go in.
        // The current organization stays signed in, so Back returns to it.
        if (code === 'MFA_ENROLLMENT_REQUIRED') {
          navigateAfterSessionChange(twoFactorSetupHref('/', tenantId))
          return
        }
        toast.error(authErrorText(code, t, t('org.switchFailed', 'Could not switch organization')))
      }
    },
    [switchTeam, isTransitioning, organizations, currentTenant?.id, t]
  )

  // A switch drops the page of this organization: unsaved work asks first.
  const [askSwitch, setAskSwitch] = React.useState<string | null>(null)
  const handleSelect = React.useCallback(
    (tenantId: string) => {
      if (tenantId !== currentTenant?.id && hasUnsavedInput({ onScreenOnly: true })) {
        setIsOpen(false)
        setAskSwitch(tenantId)
        return
      }
      return switchTo(tenantId)
    },
    [switchTo, currentTenant?.id]
  )

  // Keyboard shortcuts: ⌘⇧1-9 / Ctrl+Shift+1-9.
  //
  // Shift avoids the browser's own tab shortcuts (⌘1… on macOS, Ctrl+1… on
  // Windows/Linux). With Shift held, `event.key` is the shifted character
  // (`!`), so match the physical key (`event.code`, e.g. `Digit1`).
  React.useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || !event.shiftKey) return
      const match = event.code.match(/^Digit([1-9])$/)
      if (!match) return
      const index = parseInt(match[1], 10) - 1
      const target = organizations[index]
      if (target && !target.blockedReason && !target.organizationSuspended) {
        event.preventDefault()
        handleSelect(organizations[index].id)
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [organizations, handleSelect])

  // Load the organization list once the app is ready (one cached request), so
  // the row knows whether there is anything to switch to before it is opened.
  React.useEffect(() => {
    if (isBootstrapped) loadTenants()
  }, [isBootstrapped, loadTenants])

  const closeAll = React.useCallback(() => {
    setIsOpen(false)
    setOpenMobile(false)
  }, [setOpenMobile])

  const goCreate = React.useCallback(() => {
    closeAll()
    if (heldByUnsavedChanges(CREATE_ORGANIZATION_URL)) return
    router.push(CREATE_ORGANIZATION_URL)
  }, [closeAll, router])

  const currentName = currentTenant?.name || currentTenant?.slug || ''

  // Loading state
  if (isLoading && organizations.length === 0) {
    return (
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuButton className={SIDEBAR_CONTEXT_ROW_CLASS} disabled>
            <div className={cn(SIDEBAR_CHIP_CLASS, 'animate-pulse')}>
              <Loader2 className="size-4 animate-spin text-muted-foreground" />
            </div>
            <div className="h-4 w-24 rounded bg-muted animate-pulse group-data-[collapsible=icon]:hidden" />
          </SidebarMenuButton>
        </SidebarMenuItem>
      </SidebarMenu>
    )
  }

  // No organization. Nothing to offer when only the platform administrator
  // creates organizations.
  if (!currentTenant) {
    if (isLoading || organizations.length > 0 || !canCreate) return null
    const createLabel = t('org.create', 'Create organization')
    return (
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuButton
            className={SIDEBAR_CONTEXT_ROW_CLASS}
            tooltip={createLabel}
            onClick={goCreate}
          >
            <div className={cn(SIDEBAR_CHIP_CLASS, 'bg-transparent ring-0 border border-dashed')}>
              <Plus className="size-4" />
            </div>
            <span className="truncate font-semibold group-data-[collapsible=icon]:hidden">
              {createLabel}
            </span>
          </SidebarMenuButton>
        </SidebarMenuItem>
      </SidebarMenu>
    )
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <Popover
          open={isOpen}
          onOpenChange={(open) => {
            setIsOpen(open)
            if (open) loadTenants()
          }}
        >
          <PopoverTrigger asChild>
            <SidebarMenuButton
              className={cn(
                SIDEBAR_CONTEXT_ROW_CLASS,
                'data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground'
              )}
              tooltip={currentName}
              aria-label={t('org.details', 'Organization details') + `: ${currentName}`}
              disabled={isTransitioning}
              data-testid="team-switcher-trigger"
            >
              {/* The initials repeat the name beside them: drawn as decorative
                  text, so the visible label inside the accessible name is the
                  name itself. */}
              {isTransitioning ? (
                <div className={SIDEBAR_CHIP_CLASS} aria-hidden>
                  <Loader2 className="size-4 animate-spin" />
                </div>
              ) : (
                <DecorativeText
                  as="div"
                  text={orgInitials(currentName)}
                  className={SIDEBAR_CHIP_CLASS}
                />
              )}

              <span
                className={cn(
                  'min-w-0 flex-1 truncate text-start text-body font-semibold group-data-[collapsible=icon]:hidden',
                  'in-data-[mobile=true]:text-base' // design-ok: drawer 16/24 600
                )}
              >
                {currentName}
              </span>
              {/* The row always opens the organization card: the chevron says
                  so, with one organization too (hidden in the icon rail). */}
              <span
                className={cn(
                  SIDEBAR_TRAILING_SLOT_CLASS,
                  '-me-1.5 group-data-[collapsible=icon]:hidden'
                )}
                data-testid="team-switcher-chevron-slot"
              >
                <ChevronsUpDown
                  className="size-4 text-muted-foreground"
                  data-testid="team-switcher-chevron"
                  aria-hidden
                />
              </span>
            </SidebarMenuButton>
          </PopoverTrigger>

          <PopoverContent
            className="w-80 max-w-[calc(100vw-2rem)] p-0"
            align="start"
            side={isMobile ? 'bottom' : 'right'}
            sideOffset={isMobile ? 4 : 8}
            aria-label={t('org.details', 'Organization details')}
            // Copying over plain HTTP focuses a hidden textarea on <body>
            // (src/lib/clipboard.ts); that is not the user leaving the card.
            onFocusOutside={(event) => {
              if (isClipboardTextarea(event.target)) event.preventDefault()
            }}
          >
            <OrgCard
              current={{
                id: currentTenant.id,
                name: currentName,
                role: currentTenant.role,
              }}
              organizations={organizations}
              membersLink={membersLink}
              apiKeysLink={apiKeysLink}
              canCreate={canCreate}
              email={user?.email}
              isSwitching={isTransitioning}
              onSwitch={handleSelect}
              onCreate={goCreate}
              onNavigate={closeAll}
            />
          </PopoverContent>
        </Popover>
        <ConfirmDialog
          open={askSwitch !== null}
          onOpenChange={(open) => !open && setAskSwitch(null)}
          destructive
          title={t('common.leaveGuard.leaveTitle')}
          desc={t('common.leaveGuard.leaveDesc')}
          cancelBtnText={t('common.leaveGuard.stay')}
          confirmText={t('common.leaveGuard.leave')}
          handleConfirm={() => {
            const to = askSwitch
            setAskSwitch(null)
            if (to) void switchTo(to)
          }}
        />
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
