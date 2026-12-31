'use client'

import { Plus } from 'lucide-react'
import type { ReactNode } from 'react'
import { useRouter } from 'next/navigation'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { useOwnAccess } from '@/features/ai-access/api/use-ai-access'
import { Permission, useCanMutate, useHasPermission } from '@/lib/permissions'

import { useMcpStatus } from '../api/connections'
import { McpOffNotice } from './mcp-off-notice'
import { NotOnAIList } from './not-on-ai-list'

/**
 * The way from a person's own connected applications to the page that connects
 * one: a button, or the reason why connecting does not work now. Nothing for
 * who may not open that page.
 */
export function useConnectApp(): { action?: ReactNode; reason?: ReactNode } {
  const { t } = useTranslation()
  const router = useRouter()
  const mayOpen = useHasPermission(Permission.ApiKeysRead)
  const canTurnOn = useCanMutate('PUT /api/v1/mcp-access/settings')
  const status = useMcpStatus(mayOpen)
  const access = useOwnAccess(mayOpen)
  if (!mayOpen || status.isLoading || access.isLoading) return {}
  if (status.data?.enabled === false) {
    return {
      reason: (
        <McpOffNotice
          commands={false}
          canTurnOn={canTurnOn}
          onOpenPolicy={() => router.push('/settings/mcp?tab=policy')}
        />
      ),
    }
  }
  if (access.data?.role === 'none') return { reason: <NotOnAIList /> }
  return {
    action: (
      <Button asChild variant="outline" size="sm">
        <Link href="/settings/mcp">
          <Plus aria-hidden />
          {t('mcp.myConnections.connect', 'Connect an AI app')}
        </Link>
      </Button>
    ),
  }
}
