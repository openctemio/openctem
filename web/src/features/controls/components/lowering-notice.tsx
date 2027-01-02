'use client'

import { useState } from 'react'
import useSWR from 'swr'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { get, post } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatCalendarDate } from '@/lib/format-metric'
import { Permission, useHasPermission } from '@/lib/permissions'

const URL = '/api/v1/sla-policies/control-lowering'

interface ControlLowering {
  pending: boolean
  ends_at?: string
  /** Sent only to a person who may change SLA settings. */
  impact?: {
    raised: number
    to_p0: number
    to_p1: number
  }
}

/**
 * Says, during the notice period, when compensating controls stop lowering
 * finding priority and what that moves. Nothing outside the period.
 */
export function LoweringNotice() {
  const { t, locale } = useTranslation()
  const canRead = useHasPermission(Permission.SLARead)
  const canApply = useHasPermission(Permission.SLAWrite)
  const { data, mutate } = useSWR<ControlLowering>(canRead ? URL : null, get, {
    revalidateOnFocus: false,
  })
  const [confirming, setConfirming] = useState(false)

  if (!data?.pending || !data.ends_at) return null
  const impact = data.impact

  const apply = async () => {
    try {
      await post(`${URL}/apply`, {})
      toast.success(
        t('validation.controls.lowering.applied', 'Controls no longer lower priority.')
      )
      setConfirming(false)
      await mutate()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('validation.controls.lowering.applyFailed', 'Could not apply it.'))
      )
    }
  }

  return (
    <>
      <Alert>
        <AlertTitle>
          {t(
            'validation.controls.lowering.title',
            'New priority rule from {date}',
            { date: formatCalendarDate(data.ends_at, locale) }
          )}
        </AlertTitle>
        <AlertDescription>
          {impact && (
            <>
              <p>
                {t(
                  'validation.controls.lowering.impact',
                  '{count, plural, one {# finding} other {# findings}} will move up, {p1} to P1 and {p0} to P0.',
                  { count: impact.raised, p0: impact.to_p0, p1: impact.to_p1 }
                )}
              </p>
              <p>
                {t(
                  'validation.controls.lowering.dates',
                  'Their due dates may come closer, but none becomes overdue at once.'
                )}
              </p>
            </>
          )}
          {canApply && (
            <div>
              <Button size="sm" variant="outline" onClick={() => setConfirming(true)}>
                {t('validation.controls.lowering.apply', 'Apply now')}
              </Button>
            </div>
          )}
        </AlertDescription>
      </Alert>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t('validation.controls.lowering.confirmTitle', 'Apply the new rule now?')}
        desc={t(
          'validation.controls.lowering.confirmDesc',
          'Open findings are ranked again without controls, and this cannot be undone.'
        )}
        confirmText={t('validation.controls.lowering.apply', 'Apply now')}
        handleConfirm={apply}
        audited
      />
    </>
  )
}
