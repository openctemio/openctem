import type { Metadata } from 'next'

import { StepUpDialogHost } from '@/components/step-up-dialog'
import { PermissionProvider } from '@/context/permission-provider'
import { TenantProvider } from '@/context/tenant-provider'
import { ConsentView } from '@/features/mcp-oauth/components/consent-view'
import { serverTranslator } from '@/lib/server-translator'

export async function generateMetadata(): Promise<Metadata> {
  const t = await serverTranslator()
  return {
    title: t('mcp.page.consentTitle', 'Connect an application'),
    robots: { index: false, follow: false },
  }
}

interface ConsentPageProps {
  searchParams: Promise<{ request?: string | string[] }>
}

/**
 * /oauth/consent?request=<id>: an AI application (MCP client) asks to
 * connect (RFC-062). The page needs a signed-in session: without one the
 * proxy sends the person to sign in and back here.
 */
export default async function ConsentPage({ searchParams }: ConsentPageProps) {
  const { request } = await searchParams
  const requestId = typeof request === 'string' ? request : null
  return (
    <TenantProvider>
      {/* The page lists what is allowed: the wide card, in every state. */}
      <div data-entry-width="wide" className="contents">
        {/* Outside the app shell: the links to the settings need the person's rights. */}
        <PermissionProvider>
          <ConsentView requestId={requestId} />
        </PermissionProvider>
      </div>
      {/* Approving a publisher from here needs a recent sign-in. */}
      <StepUpDialogHost />
    </TenantProvider>
  )
}
