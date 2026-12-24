import type { Metadata } from 'next'

import { TenantProvider } from '@/context/tenant-provider'
import { DeviceCodeView } from '@/features/mcp-oauth/components/device-code-view'
import { serverTranslator } from '@/lib/server-translator'

export async function generateMetadata(): Promise<Metadata> {
  const t = await serverTranslator()
  return {
    title: t('mcp.page.deviceTitle', 'Connect a terminal'),
    robots: { index: false, follow: false },
  }
}

/**
 * /oauth/device: the verification page of the device authorization grant
 * (api docs/rfcs/RFC-062 §6a). The page needs a signed-in session: without
 * one the proxy sends the person to sign in and back here.
 */
export default function DeviceCodePage() {
  return (
    <TenantProvider>
      <DeviceCodeView />
    </TenantProvider>
  )
}
