'use client'

import { EntryCard } from '@/components/entry'
import { OrgLinkGate } from '@/components/layout/org-link-gate'
import { withOrg } from '@/lib/org-link'

import { ConsentView } from './consent-view'
import { OrganizationRefused } from './organization-refused'

/**
 * A request made at the address of one organization names it (`?org=`): the
 * page opens that organization before it asks for the request, or says why it
 * would not open.
 */
export function ConsentLink({ requestId }: { requestId: string | null }) {
  return (
    <OrgLinkGate
      refused={({ organization, code }) => (
        <EntryCard>
          <OrganizationRefused
            organization={organization}
            code={code}
            returnTo={withOrg(`/oauth/consent?request=${requestId ?? ''}`, organization.id)}
          />
        </EntryCard>
      )}
    >
      <ConsentView requestId={requestId} />
    </OrgLinkGate>
  )
}
