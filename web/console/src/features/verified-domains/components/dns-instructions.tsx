'use client'

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { CopyableValue } from '@console/features/sso/components/copyable-value'
import type { VerifiedDomainInstructions } from '../types/verified-domain.types'

/**
 * DNS TXT verification record + a short explainer. Shown after adding a
 * domain and re-exposed on each pending/failed row so the admin can re-copy.
 */
export function DnsInstructions({
  instructions,
  className,
}: {
  instructions: VerifiedDomainInstructions
  className?: string
}) {
  const { t } = useTranslation()

  return (
    <div className={cn('space-y-3 rounded-md border bg-muted/30 p-3', className)}>
      <p className="text-muted-foreground text-xs">
        {t(
          'admin.dnsInstructions.instructions',
          '1) Add this TXT record at your DNS provider. 2) Click Verify now. DNS changes can take a while to propagate, so re-check if it is not picked up yet.'
        )}
      </p>
      <CopyableValue
        label={t('admin.dnsInstructions.hostName', 'Host / Name')}
        value={instructions.host}
      />
      <CopyableValue label={t('admin.dnsInstructions.type', 'Type')} value={instructions.type} />
      <CopyableValue label={t('admin.dnsInstructions.value', 'Value')} value={instructions.value} />
    </div>
  )
}
