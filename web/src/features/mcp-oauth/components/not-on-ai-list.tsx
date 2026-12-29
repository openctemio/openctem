'use client'

import { UserCheck } from 'lucide-react'

import Link from '@/components/link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { useOwnAccess } from '@/features/ai-access/api/use-ai-access'

/**
 * Said where a person connects an application while they are not on the list of
 * who can use AI: the steps stay to be read, and the consent page stops there.
 * The link is for who may change the list.
 */
export function NotOnAIList() {
  const { t } = useTranslation()
  const { data } = useOwnAccess(true)
  if (data?.role !== 'none') return null
  return (
    <Alert data-slot="not-on-ai-list">
      <UserCheck aria-hidden />
      <AlertDescription>
        <p>
          {t(
            'mcp.notOnList.body',
            'Your AI application gets no answers until an owner or administrator adds you under “Who can use AI”.'
          )}{' '}
          {data.can_change && (
            <Link href="/settings/ai/access" className="font-medium underline">
              {t('mcp.notOnList.open', 'Open the list')}
            </Link>
          )}
        </p>
      </AlertDescription>
    </Alert>
  )
}
