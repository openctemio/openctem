'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'

/** Whether organization owners may set up their own sign-in. */
export interface OrganizationSetup {
  owners: boolean
  /** True after an upgrade until an administrator allows it or keeps it. */
  needs_answer: boolean
  source: string
  version: number
}

const PATH = '/settings/organization-setup'

export function useOrganizationSetup() {
  return useSWR<OrganizationSetup>(PATH, adminFetcher)
}

export function saveOrganizationSetup(body: { owners: boolean; reason: string; version: number }) {
  return adminFetch<OrganizationSetup>(PATH, { method: 'PUT', body })
}

/** Answers the question of an upgrade with the state it already has. */
export function keepOrganizationSetup() {
  return adminFetch<OrganizationSetup>(`${PATH}/keep`, { method: 'POST' })
}
