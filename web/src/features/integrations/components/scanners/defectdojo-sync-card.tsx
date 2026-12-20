'use client'

/**
 * Pull findings from a connected DefectDojo now (POST /integrations/defectdojo/sync).
 * Shown to callers with integrations:manage when the organization has an
 * enabled DefectDojo integration. The API syncs the caller's own tenant only.
 */

import { useState } from 'react'
import { toast } from 'sonner'
import { Loader2, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { post } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions, Permission } from '@/lib/permissions'
import { useSecurityIntegrationsApi } from '@/features/integrations/api/use-integrations-api'

interface SyncResult {
  findings_pulled: number
  findings_created: number
  findings_updated: number
}

export function DefectDojoSyncCard() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const allowed = can(Permission.IntegrationsManage)
  const { data } = useSecurityIntegrationsApi(allowed)
  const [busy, setBusy] = useState(false)

  const connected = allowed
    ? (data?.data ?? []).some(
        (i) => (i.provider as string) === 'defectdojo' && i.status !== 'disabled'
      )
    : false
  if (!connected) return null

  const sync = async () => {
    setBusy(true)
    try {
      const r = await post<SyncResult>('/api/v1/integrations/defectdojo/sync')
      toast.success(
        t(
          'settings.scanners.defectdojo.done',
          '{pulled} findings pulled: {created} new, {updated} updated',
          { pulled: r.findings_pulled, created: r.findings_created, updated: r.findings_updated }
        )
      )
    } catch (e) {
      toast.error(
        getErrorMessage(e, t('settings.scanners.defectdojo.failed', 'DefectDojo sync failed'))
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-wrap items-center justify-between gap-3 py-4">
        <div className="min-w-0">
          <p className="text-sm font-medium">
            {t('settings.scanners.defectdojo.title', 'DefectDojo')}
          </p>
          <p className="text-sm text-muted-foreground">
            {t(
              'settings.scanners.defectdojo.body',
              'Pull the latest findings from your DefectDojo now.'
            )}
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={sync} disabled={busy}>
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          {t('settings.scanners.defectdojo.action', 'Sync now')}
        </Button>
      </CardContent>
    </Card>
  )
}
