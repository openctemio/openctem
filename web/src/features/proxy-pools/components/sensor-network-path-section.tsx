'use client'

import { useState } from 'react'
import { AlertTriangle, Info, Waypoints } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout, DetailDisclosure, DetailSection } from '@/features/shared'
import { Permission, useHasPermission } from '@/lib/permissions'

import {
  invalidateProxyPools,
  setProxyAssignment,
  useProxyAssignments,
  useProxyPools,
} from '../api/use-proxy-pools'
import { describeProxyError, isReachUnansweredError } from '../lib/errors'
import { hostDirectState } from '../lib/host-direct'
import {
  POOL_PREFIX,
  pathRequest,
  pathValue,
  pathWarning,
  type PathWarning,
} from '../lib/path-warning'
import { needsReachAnswer } from '../lib/reach'
import type { ProxyPool } from '../types'
import { AssignPoolDialog } from './assign-pool-dialog'
import { ReachQuestion } from './reach-question'

export { pathRequest, pathValue, pathWarning, type PathWarning }

/**
 * Sensor detail: the sensor's network path. Hidden without
 * sensors:egress:read; changing it needs sensors:egress:write. Not offered
 * for shared sensors, which never use an organization's proxies.
 */
export function SensorNetworkPathSection({
  sensorId,
  capabilities,
}: {
  sensorId: string
  /** What the sensor last reported (null: never reported). */
  capabilities?: string[] | null
}) {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.SensorEgressRead)
  const canWrite = useHasPermission(Permission.SensorEgressWrite)
  const pools = useProxyPools(canRead)
  const assignments = useProxyAssignments(canRead)
  const [saving, setSaving] = useState(false)
  const [confirmDirect, setConfirmDirect] = useState(false)
  // A pool choice that would leave this sensor without jobs, asked first.
  const [confirmPool, setConfirmPool] = useState<string | null>(null)
  // A pool nobody said where it leads: the question comes before the choice.
  const [asking, setAsking] = useState<ProxyPool | null>(null)
  if (!canRead) return null

  const failed = !!pools.error || !!assignments.error
  const loading = !failed && (!pools.data || !assignments.data)
  const row = assignments.data?.items.find((a) => a.sensor_id === sensorId)
  const value = pathValue(row?.mode, row?.pool_id)
  const list = pools.data?.items ?? []
  // A pool the list no longer holds would show a blank select.
  const known =
    value === 'inherit' || value === 'direct' || list.some((p) => `${POOL_PREFIX}${p.id}` === value)
  const own = list.find((p) => `${POOL_PREFIX}${p.id}` === value)
  const defaultOn = list.some((p) => p.is_default && p.enabled)
  // A host direct-only sensor takes no pool: its scans run direct (set on
  // the host) unless a pool is chosen for it, which holds its jobs.
  const hostState =
    loading || failed ? null : hostDirectState(known ? value : 'inherit', capabilities)
  const warning =
    loading || failed || hostState
      ? null
      : pathWarning(known ? value : 'inherit', list, capabilities)

  async function change(next: string) {
    setSaving(true)
    try {
      await setProxyAssignment(sensorId, pathRequest(next))
      await invalidateProxyPools()
    } catch (e) {
      const pool = list.find((p) => `${POOL_PREFIX}${p.id}` === next)
      if (pool && isReachUnansweredError(e)) {
        setAsking(pool)
        return
      }
      toast.error(
        describeProxyError(
          e,
          t,
          t('proxyPools.sensor.saveFailed', 'Could not save the network path')
        )
      )
    } finally {
      setSaving(false)
    }
  }

  function choose(next: string) {
    // Direct sends this sensor's scans from its own address, around the
    // organization's proxies: ask first while they are on.
    if (next === 'direct' && defaultOn) setConfirmDirect(true)
    else if (pathWarning(next, list, capabilities) === 'unsupported') setConfirmPool(next)
    else pick(next)
  }

  /** Saves the choice, after the question when the pool has no answer yet. */
  function pick(next: string) {
    const unanswered = list.find((p) => `${POOL_PREFIX}${p.id}` === next && !p.carries_confirmed)
    if (unanswered) setAsking(unanswered)
    else void change(next)
  }

  return (
    <DetailSection title={t('proxyPools.sensor.title', 'Network path')} icon={Waypoints}>
      <div className="space-y-2">
        {failed ? (
          <div className="flex flex-wrap items-center gap-2" role="alert">
            <p className="text-sm text-destructive">
              {t('proxyPools.sensor.loadFailed', 'Could not load the network path.')}
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                void pools.mutate()
                void assignments.mutate()
              }}
            >
              {t('common.retry', 'Retry')}
            </Button>
          </div>
        ) : loading ? (
          <Skeleton className="h-9 w-full" data-testid="network-path-skeleton" />
        ) : (
          <>
            <label htmlFor="sensor-network-path" className="sr-only">
              {t('proxyPools.sensor.title', 'Network path')}
            </label>
            <Select
              value={known ? value : 'inherit'}
              disabled={!canWrite || saving}
              onValueChange={choose}
            >
              <SelectTrigger id="sensor-network-path" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="inherit">
                  {t('proxyPools.sensor.inherit', 'Inherit (organization default)')}
                </SelectItem>
                <SelectItem value="direct">{t('proxyPools.sensor.direct', 'Direct')}</SelectItem>
                {list.map((p) => (
                  <SelectItem key={p.id} value={`${POOL_PREFIX}${p.id}`}>
                    {p.enabled
                      ? p.name
                      : t('proxyPools.sensor.poolDisabled', '{name} (disabled, scans fail)', {
                          name: p.name,
                        })}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </>
        )}
        {own && needsReachAnswer(own) && <ReachQuestion pool={own} canWrite={canWrite} />}
        {hostState === 'direct-host' && (
          <DetailCallout
            tone="info"
            icon={Info}
            title={t('proxyPools.sensor.hostDirectTitle', 'Direct (set on the sensor host)')}
          >
            {t(
              'proxyPools.sensor.hostDirectBody',
              "This sensor's owner set it to run scans direct (SENSOR_SCAN_EGRESS=direct-only). It sends scans from its own address and does not use proxy pools. Change that setting on the sensor host to use them."
            )}
          </DetailCallout>
        )}
        {hostState === 'host-conflict' && (
          <DetailCallout
            tone="warning"
            icon={AlertTriangle}
            title={t('proxyPools.sensor.hostConflictTitle', 'This sensor receives no scan jobs')}
          >
            {t(
              'proxyPools.sensor.hostConflictBody',
              'A pool is chosen for this sensor, but its owner set it to run scans direct on the sensor host. Its scans wait; they never go direct. Choose Inherit, or change the sensor setting.'
            )}
          </DetailCallout>
        )}
        {warning === 'pool-disabled' && (
          <DetailCallout
            tone="warning"
            icon={AlertTriangle}
            title={t('proxyPools.sensor.warnDisabledTitle', 'The chosen pool is disabled')}
          >
            {t(
              'proxyPools.sensor.warnDisabledBody',
              "This sensor's scans fail until you enable the pool or choose another path. They never go direct."
            )}
          </DetailCallout>
        )}
        {warning === 'unsupported' && (
          <DetailCallout
            tone="warning"
            icon={AlertTriangle}
            title={t('proxyPools.sensor.warnUnsupportedTitle', 'This sensor receives no scan jobs')}
          >
            {t(
              'proxyPools.sensor.warnUnsupportedBody',
              'A proxy pool applies to it and it does not report proxy support. Upgrade it and run it with network confinement, or choose Direct.'
            )}
          </DetailCallout>
        )}
        {warning === 'validate-waits' && (
          <DetailCallout
            tone="info"
            icon={Info}
            title={t('proxyPools.sensor.warnValidateTitle', 'Validation jobs wait')}
          >
            {t(
              'proxyPools.sensor.warnValidateBody',
              "This sensor's version does not send validation probes through the proxy pool, so it receives no validation jobs while a pool applies. Scans run through the pool."
            )}
          </DetailCallout>
        )}
        <p className="text-xs text-muted-foreground">
          {t('proxyPools.sensor.summary', "The proxy pool that carries this sensor's scans.")}
        </p>
        <DetailDisclosure
          summary={t('proxyPools.sensor.howItWorks', 'How network paths work')}
          className="text-xs"
        >
          <ul className="mt-1 list-disc space-y-1 ps-4 text-muted-foreground">
            <li>
              {t(
                'proxyPools.sensor.help.internet',
                'A pool that goes out to the internet carries public addresses only.'
              )}
            </li>
            <li>
              {t(
                'proxyPools.sensor.help.support',
                'A sensor without proxy support gets no scans while a pool applies.'
              )}
            </li>
            <li>
              {t(
                'proxyPools.sensor.help.closed',
                'What a pool carries never falls back to a direct connection.'
              )}
            </li>
          </ul>
        </DetailDisclosure>
      </div>
      <ConfirmDialog
        open={confirmDirect}
        onOpenChange={setConfirmDirect}
        destructive
        title={t('proxyPools.sensor.directTitle', 'Send this sensor direct?')}
        desc={t(
          'proxyPools.sensor.directDesc',
          "The organization's proxies are on. A direct sensor sends its scan traffic from its own address, around them."
        )}
        confirmText={t('proxyPools.sensor.directConfirm', 'Go direct')}
        handleConfirm={() => {
          setConfirmDirect(false)
          return change('direct')
        }}
      />
      <ConfirmDialog
        open={confirmPool !== null}
        onOpenChange={(open) => !open && setConfirmPool(null)}
        destructive
        title={t('proxyPools.sensor.poolTitle', 'This sensor would stop getting scan jobs')}
        desc={t(
          'proxyPools.sensor.poolDesc',
          'The sensor does not report proxy support, so a proxy pool cannot carry its scans and none are sent to it. Upgrade it and run it with network confinement, or choose Direct.'
        )}
        confirmText={t('proxyPools.sensor.poolConfirm', 'Use the pool anyway')}
        handleConfirm={() => {
          const next = confirmPool
          setConfirmPool(null)
          if (next) pick(next)
        }}
      />
      {asking && (
        <AssignPoolDialog
          pool={asking}
          sensorId={sensorId}
          onCancel={() => setAsking(null)}
          onAssign={async () => {
            await setProxyAssignment(sensorId, pathRequest(`${POOL_PREFIX}${asking.id}`))
            await invalidateProxyPools()
            setAsking(null)
          }}
        />
      )}
    </DetailSection>
  )
}
