'use client'

import { useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared'

import { invalidateProxyPools, updateProxyPool } from '../api/use-proxy-pools'
import { describeProxyError } from '../lib/errors'
import type { ProxyPool, ProxyReach } from '../types'

/**
 * Asks where a pool leads that sensors already use. Until somebody answers it
 * works as before the question existed: it carries every target.
 */
export function ReachQuestion({ pool, canWrite }: { pool: ProxyPool; canWrite: boolean }) {
  const { t } = useTranslation()
  const [saving, setSaving] = useState(false)

  async function answer(carries: ProxyReach) {
    setSaving(true)
    try {
      await updateProxyPool(pool.id, { carries })
      await invalidateProxyPools()
      toast.success(t('proxyPools.toast.poolSaved', 'Pool saved'))
    } catch (e) {
      toast.error(
        describeProxyError(e, t, t('proxyPools.toast.saveFailed', 'Could not save the proxies'))
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <div data-testid="reach-question">
      <DetailCallout
        tone="warning"
        icon={AlertTriangle}
        title={t('proxyPools.reach.question', 'Where does this proxy lead?')}
        actions={
          canWrite && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={saving}
                onClick={() => void answer('public')}
              >
                {t('proxyPools.reach.public.title', 'Out to the internet')}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={saving}
                onClick={() => void answer('all')}
              >
                {t('proxyPools.reach.all.title', 'Into your network')}
              </Button>
            </>
          )
        }
      >
        {t(
          'proxyPools.reach.ask',
          'Scans of internal addresses go through it now. If the proxy is outside your company, choose Out to the internet.'
        )}
      </DetailCallout>
    </div>
  )
}
