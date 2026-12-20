'use client'

/**
 * Network services of an asset (port, protocol, product) with an Add service
 * form for callers who may change assets. Hidden when there is nothing to
 * show and the caller cannot add one.
 */

import { useState } from 'react'
import { toast } from 'sonner'
import { Plus, Server } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { addAssetService, useAssetServices, type AssetService } from '../hooks/use-asset-services'

/** Port 1..65535 as typed, or null. */
export function parsePort(raw: string): number | null {
  if (!/^\d{1,5}$/.test(raw.trim())) return null
  const n = Number(raw)
  return n >= 1 && n <= 65535 ? n : null
}

function serviceLine(s: AssetService): string {
  return [s.service_type, s.product, s.version].filter(Boolean).join(' ')
}

export function AssetServicesSection({ assetId }: { assetId: string }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const example = useExamplePlaceholder()
  const { data, error, mutate } = useAssetServices(assetId)
  const [adding, setAdding] = useState(false)
  const [port, setPort] = useState('')
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp')
  const [type, setType] = useState('')
  const [busy, setBusy] = useState(false)

  const items = data?.data ?? []
  const canWrite = can(Permission.AssetsWrite)
  if (error || !data || (items.length === 0 && !canWrite)) return null

  const parsed = parsePort(port)
  const valid = parsed !== null && type.trim() !== ''

  const save = async () => {
    if (!valid || parsed === null) {
      toast.error(t('assetServices.invalid', 'Enter a port from 1 to 65535 and a service name'))
      return
    }
    setBusy(true)
    try {
      await addAssetService(assetId, {
        protocol,
        port: parsed,
        service_type: type.trim(),
      })
      await mutate()
      toast.success(t('assetServices.added', 'Service added'))
      setAdding(false)
      setPort('')
      setType('')
    } catch (e) {
      toast.error(getErrorMessage(e, t('assetServices.addFailed', 'Could not add the service')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-2 text-base">
          <Server className="h-4 w-4" aria-hidden />
          {t('assetServices.title', 'Services')}
        </CardTitle>
        <Can permission={Permission.AssetsWrite} mode="hide">
          {!adding && (
            <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
              <Plus className="h-4 w-4" />
              {t('assetServices.add', 'Add service')}
            </Button>
          )}
        </Can>
      </CardHeader>
      <CardContent className="space-y-3">
        {items.length === 0 && !adding && (
          <EmptyState
            icon={Server}
            card={false}
            title={t('assetServices.empty', 'No services recorded for this asset')}
          />
        )}
        {items.length > 0 && (
          <ul className="divide-y">
            {items.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span className="font-mono">
                  {s.port}/{s.protocol}
                </span>
                <span className="min-w-0 flex-1 truncate">{s.name || serviceLine(s)}</span>
                {s.is_public && (
                  <Badge variant="outline">{t('assetServices.public', 'Public')}</Badge>
                )}
                {s.tls_enabled && <Badge variant="outline">{t('assetServices.tls', 'TLS')}</Badge>}
              </li>
            ))}
          </ul>
        )}
        {adding && (
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="svc-port">{t('assetServices.port', 'Port')}</Label>
              <Input
                id="svc-port"
                inputMode="numeric"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                aria-invalid={port !== '' && parsed === null}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="svc-protocol">{t('assetServices.protocol', 'Protocol')}</Label>
              <select
                id="svc-protocol"
                className="h-9 w-full rounded-md border bg-background px-2 text-sm"
                value={protocol}
                onChange={(e) => setProtocol(e.target.value === 'udp' ? 'udp' : 'tcp')}
              >
                <option value="tcp">{t('assetServices.tcp', 'TCP')}</option>
                <option value="udp">{t('assetServices.udp', 'UDP')}</option>
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="svc-type">{t('assetServices.type', 'Service')}</Label>
              <Input
                id="svc-type"
                value={type}
                placeholder={example('https')}
                maxLength={100}
                onChange={(e) => setType(e.target.value)}
              />
            </div>
            <div className="flex gap-2 sm:col-span-3">
              <Button size="sm" onClick={save} disabled={busy}>
                {t('assetServices.save', 'Save')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setAdding(false)} disabled={busy}>
                {t('common.cancel', 'Cancel')}
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
