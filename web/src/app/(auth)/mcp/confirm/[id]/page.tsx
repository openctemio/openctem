import type { Metadata } from 'next'

import { StepUpDialogHost } from '@/components/step-up-dialog'
import { TenantProvider } from '@/context/tenant-provider'
import { ConfirmLink } from '@/features/mcp-oauth/components/confirm-link'
import { serverTranslator } from '@/lib/server-translator'

export async function generateMetadata(): Promise<Metadata> {
  const t = await serverTranslator()
  return {
    title: t('mcp.page.confirmTitle', 'Confirm a change'),
    robots: { index: false, follow: false },
  }
}

interface ConfirmPageProps {
  params: Promise<{ id: string }>
}

/**
 * /mcp/confirm/<id>: an AI application asked to change data (RFC-062 §10).
 * The page needs a signed-in session; the proxy sends the person to sign in
 * and back here.
 */
export default async function ConfirmPage({ params }: ConfirmPageProps) {
  const { id } = await params
  return (
    <TenantProvider>
      <ConfirmLink id={id ?? null} />
      {/* Some changes need a new sign-in. */}
      <StepUpDialogHost />
    </TenantProvider>
  )
}
