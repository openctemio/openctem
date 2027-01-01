'use client'

import { useEffect, useState } from 'react'

import { useTenant } from '@/context/tenant-provider'
import { membershipStep } from '@/features/account/lib/membership-step'
import type { ChooserNote } from '@/features/tenant/components/organization-chooser'
import { rememberLastOrganization } from '@/features/tenant/lib/last-organization'

function noteFor(code: string | undefined): ChooserNote | null {
  const step = membershipStep(code)
  if (step === 'single_sign_on') return 'sso'
  if (step === 'two_factor_setup' || step === 'two_factor_sign_in') return 'mfa'
  return null
}

/**
 * The organization a page of an AI connection acts in (the consent page, the
 * code page), changed through the session. An organization that would not
 * open is kept in `refused` so the page says why and offers no action for it.
 */
export function useOrganizationChoice(onChange?: () => void) {
  const { currentTenant, tenants, loadTenants, switchTeam, isSwitching } = useTenant()
  const [refused, setRefused] = useState<{ id: string; code?: string } | null>(null)
  const [notes, setNotes] = useState<Record<string, ChooserNote>>({})
  const tenantId = currentTenant?.id ?? null

  useEffect(() => {
    loadTenants()
  }, [loadTenants])

  const choose = async (id: string) => {
    setRefused(null)
    onChange?.()
    if (id === tenantId) return
    try {
      await switchTeam(id, { keepLocation: true })
      rememberLastOrganization(id)
    } catch (e: unknown) {
      const code = (e as { code?: string }).code
      setRefused({ id, code })
      const note = noteFor(code)
      if (note) setNotes((n) => ({ ...n, [id]: note }))
    }
  }

  return { currentTenant, tenantId, tenants, isSwitching, refused, notes, choose }
}
