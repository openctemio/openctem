'use client'

/**
 * "Check integrity" on the audit log: walks the organization's tamper-evident
 * hash chain (GET /audit-logs/verify, administrators only, like the API) and
 * shows whether every entry still matches what was written. 200 means
 * intact; 409 carries the entries that no longer match.
 */

import { useState } from 'react'
import { ShieldAlert, ShieldCheck } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'
import { get } from '@/lib/api/client'
import { auditLogEndpoints } from '@/lib/api/endpoints'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions } from '@/lib/permissions'

/** The API's verify result (Go field names, no JSON tags). */
export interface ChainVerifyResult {
  Total: number
  Verified: number
  OK: boolean
  Breaks: { AuditLogID: string; ChainPosition: number; Reason: string }[] | null
}

/** How many broken entries the dialog lists. */
const LISTED = 20

export async function verifyAuditChain(): Promise<ChainVerifyResult> {
  try {
    return await get<ChainVerifyResult>(auditLogEndpoints.verifyChain())
  } catch (err) {
    // 409: the chain is broken; the body is the result.
    if (err instanceof ApiClientError && err.statusCode === 409 && err.details) {
      return err.details as unknown as ChainVerifyResult
    }
    throw err
  }
}

export function AuditChainCheck() {
  const { t } = useTranslation()
  const { isAdmin } = usePermissions()
  const [open, setOpen] = useState(false)
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<ChainVerifyResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  if (!isAdmin()) return null

  const run = async () => {
    setOpen(true)
    setRunning(true)
    setResult(null)
    setError(null)
    try {
      setResult(await verifyAuditChain())
    } catch (err) {
      setError(getErrorMessage(err, t('auditLog.chain.error')))
    } finally {
      setRunning(false)
    }
  }

  const breaks = result?.Breaks ?? []
  return (
    <>
      <Button variant="outline" size="sm" onClick={() => void run()} disabled={running}>
        <ShieldCheck aria-hidden="true" />
        {t('auditLog.chain.button')}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent size="md">
          <DialogHeader>
            <DialogTitle>{t('auditLog.chain.title')}</DialogTitle>
            <DialogDescription>{t('auditLog.chain.desc')}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {running ? (
              <p className="text-sm text-muted-foreground">{t('auditLog.chain.running')}</p>
            ) : error ? (
              <p className="text-sm text-destructive">{error}</p>
            ) : result?.OK ? (
              <p className="flex items-start gap-2 text-sm" data-testid="audit-chain-ok">
                <ShieldCheck className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                {t('auditLog.chain.ok', undefined, { count: result.Verified })}
              </p>
            ) : result ? (
              <div className="space-y-3 text-sm" data-testid="audit-chain-broken">
                <p className="flex items-start gap-2 text-destructive">
                  <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  {t('auditLog.chain.broken', undefined, {
                    count: breaks.length,
                    total: result.Total,
                  })}
                </p>
                <ul className="space-y-1">
                  {breaks.slice(0, LISTED).map((b) => (
                    <li key={`${b.ChainPosition}-${b.AuditLogID}`} className="flex gap-2">
                      <span className="font-mono">#{b.ChainPosition}</span>
                      <span>{t(`auditLog.chain.reason.${b.Reason}`, b.Reason)}</span>
                    </li>
                  ))}
                </ul>
                {breaks.length > LISTED && (
                  <p className="text-muted-foreground">
                    {t('auditLog.chain.more', undefined, { count: breaks.length - LISTED })}
                  </p>
                )}
                <p className="text-muted-foreground">{t('auditLog.chain.next')}</p>
              </div>
            ) : null}
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              {t('common.close', 'Close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
