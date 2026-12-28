'use client'

import { useState } from 'react'
import { Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'
import { KeyValueList } from '@/features/shared'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { getErrorMessage } from '@/lib/api/error-handler'

import { invalidateProxyPools, updateProxyPool, useScannerAddresses } from '../api/use-proxy-pools'
import { isReachUnansweredError } from '../lib/errors'
import { reachFacts, suggestsInternet } from '../lib/reach'
import type { ProxyPool, ProxyReach } from '../types'
import { ReachField } from './reach-field'

/**
 * Before a sensor uses a pool nobody has said where it leads: the question,
 * and what the platform has seen, so the person can tell. It gives no answer
 * of its own. The answer is saved before the assignment: when only the second
 * fails, the dialog says so and another press repeats only that one.
 */
export function AssignPoolDialog({
  pool,
  sensorId,
  onCancel,
  onAssign,
}: {
  pool: ProxyPool
  sensorId: string
  onCancel: () => void
  /** Saves the assignment and closes the dialog; rejects when it was refused. */
  onAssign: () => Promise<void>
}) {
  const { t } = useTranslation()
  const addresses = useScannerAddresses()
  const [reach, setReach] = useState<ProxyReach | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  /** The answer that was saved here already. */
  const [saved, setSaved] = useState<ProxyReach | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const facts = reachFacts(pool, sensorId, addresses.data?.items ?? [])
  const rows = [
    { key: 'proxies', label: t('proxyPools.reach.facts.proxies', 'Proxy address') },
    { key: 'exits', label: t('proxyPools.reach.facts.exits', 'Goes out to the internet at') },
    { key: 'sensor', label: t('proxyPools.reach.facts.sensor', 'This sensor goes out at') },
  ] as const
  // empty-mark-ok: the person decides by these three, so the word is the value.
  const notKnown = t('proxyPools.reach.facts.unknown', 'Not known')

  async function submit() {
    if (!reach) {
      setError(t('proxyPools.reach.required', 'Choose where this proxy leads'))
      return
    }
    setSaving(true)
    setFailed(null)
    let what = t('proxyPools.reach.answerFailed', 'The answer was not saved.')
    try {
      if (saved !== reach) {
        await updateProxyPool(pool.id, { carries: reach })
        setSaved(reach)
      }
      what = t(
        'proxyPools.reach.assignFailed',
        'The answer is saved, but this sensor does not use the pool yet.'
      )
      await onAssign()
    } catch (e) {
      const why = getErrorMessage(e, t('proxyPools.reach.tryAgain', 'Try again.'))
      setFailed(`${what} ${why}`)
      setSaving(false)
      // The answer no longer counts: the next press sends it again.
      if (isReachUnansweredError(e)) setSaved(null)
      // The page behind shows the answer that was saved.
      void invalidateProxyPools()
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !saving && onCancel()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('proxyPools.reach.assignTitle', 'Use "{name}" for this sensor?', {
              name: pool.name,
            })}
          </DialogTitle>
          <DialogDescription>
            {t('proxyPools.reach.assignDesc', 'Say once where its proxies lead.')}
          </DialogDescription>
        </DialogHeader>
        <DialogForm
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <DialogBody className="space-y-4">
            <ReachField
              value={reach}
              onChange={(v) => {
                setReach(v)
                setError(null)
                setFailed(null)
              }}
              error={error}
              suggestInternet={suggestsInternet(pool.endpoints)}
              disabled={saving}
            />
            <div className="space-y-2">
              <h3 className="text-sm font-medium">
                {t('proxyPools.reach.facts.title', 'What we have seen')}
              </h3>
              <div className="rounded-lg border p-3" data-testid="reach-facts">
                <KeyValueList
                  items={rows.map((r) => {
                    const seen = facts[r.key].join(', ')
                    return { ...r, value: seen || notKnown, token: seen !== '' }
                  })}
                />
              </div>
            </div>
            {pool.assigned_sensors > 0 && (
              <p className="text-xs text-muted-foreground">
                {t(
                  'proxyPools.reach.others',
                  'The answer also applies to the other sensors that use this pool, from their next scan.'
                )}
              </p>
            )}
          </DialogBody>
          <DialogFooter className="sm:flex-wrap">
            <FieldError
              id="assign-pool-error"
              error={failed}
              className="max-sm:order-last sm:basis-full"
            />
            <Button type="button" variant="outline" onClick={onCancel} disabled={saving}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={saving}>
              {saving && <Loader2 className="size-4 animate-spin" aria-hidden />}
              {t('proxyPools.reach.assign', 'Use this pool')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
