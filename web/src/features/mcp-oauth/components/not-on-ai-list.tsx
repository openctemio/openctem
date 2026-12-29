'use client'

import { UserCheck } from 'lucide-react'

import Link from '@/components/link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { useOwnAccess } from '@/features/ai-access/api/use-ai-access'

/**
 * Said where a person connects an application while they are not on the list of
 * who can use AI: the connection is made, and every call is refused until they
 * are. The link is for who may change the list. It never blocks connecting.
 */
export function NotOnAIList({ newTab = false }: { newTab?: boolean }) {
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
            <Link
              href="/settings/ai/access"
              className="font-medium underline"
              {...(newTab ? { target: '_blank', rel: 'noopener' } : {})}
            >
              {t('mcp.notOnList.open', 'Open the list')}
            </Link>
          )}
        </p>
      </AlertDescription>
    </Alert>
  )
}
