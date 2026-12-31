'use client'

import { EntryCard } from '@/components/entry'
import { OrgLinkGate } from '@/components/layout/org-link-gate'
import { withOrg } from '@/lib/org-link'

import { ConfirmView } from './confirm-view'
import { OrganizationRefused } from './organization-refused'

/**
 * A confirmation link names its organization (`?org=`): the page opens it
 * before it asks for the request, or says why that organization would not open.
 */
export function ConfirmLink({ id }: { id: string | null }) {
  return (
    <OrgLinkGate
      refused={({ organization, code }) => (
        <EntryCard>
          <OrganizationRefused
            organization={organization}
            code={code}
            returnTo={withOrg(`/mcp/confirm/${id ?? ''}`, organization.id)}
          />
        </EntryCard>
      )}
    >
      <ConfirmView id={id} />
    </OrgLinkGate>
  )
}
