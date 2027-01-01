'use client'

import { createContext, useContext } from 'react'

import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'

import { SERVER_NAME } from '../lib/server-name'

/** The name the shown commands give this server. */
export const ServerNameContext = createContext(SERVER_NAME)
export const useServerName = () => useContext(ServerNameContext)

/** Changes the organization of the page, which stays where it is. */
export function OrganizationSelect({ id, disabled = false }: { id?: string; disabled?: boolean }) {
  const { t } = useTranslation()
  const { currentTenant, tenants, switchTeam, isSwitching } = useTenant()
  return (
    <Select
      value={currentTenant?.id}
      onValueChange={(to) => void switchTeam(to, { keepLocation: true })}
      disabled={isSwitching || disabled}
    >
      <SelectTrigger
        id={id}
        className="w-full"
        aria-label={id ? undefined : t('mcp.consent.organization', 'Organization')}
      >
        <SelectValue placeholder={currentTenant?.name} />
      </SelectTrigger>
      <SelectContent>
        {tenants.map((tn) => (
          <SelectItem key={tn.id} value={tn.id}>
            {tn.name}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

/** For a person in several organizations: each gets a connection of its own. */
export function OrganizationStep() {
  const { t } = useTranslation()
  const name = useServerName()
  return (
    <div className="space-y-2">
      <Label htmlFor="mcp-organization">
        {t('mcp.organization.title', 'Which organization do you connect?')}
      </Label>
      <div className="sm:max-w-md">
        <OrganizationSelect id="mcp-organization" />
      </div>
      <p className="text-muted-foreground text-xs">
        {t(
          'mcp.organization.hint',
          'Its connection is named {name}; choose this organization on the permission page.',
          { name }
        )}
      </p>
      <p className="text-muted-foreground text-xs">
        {t('mcp.organization.otherTabs', 'This also switches your other open tabs.')}
      </p>
    </div>
  )
}
