'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { RelativeTime } from '@/features/shared'
import { BreakText } from '@/features/shared/components/break-text'
import { useTranslation } from '@/context/i18n-provider'
import {
  cancelAdminPromotion,
  useAdminPromotions,
  type AdminPromotionRecord,
} from '../api/use-admin-users'
import { roleName } from '../lib/role-name'
import { AdminConfirmDialog, type AdminConfirmProof } from './admin-confirm-dialog'

/**
 * Existing accounts asked to become administrators that have not answered
 * yet (Security > Administrators). Shown only when there is one; a super
 * admin can withdraw a request, which stops its link.
 */
export function PendingPromotions({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation()
  const { data, mutate } = useAdminPromotions(enabled)
  const [withdraw, setWithdraw] = useState<AdminPromotionRecord | null>(null)
  const rows = data?.data ?? []
  if (rows.length === 0) return null

  const confirm = async (proof: AdminConfirmProof) => {
    if (!withdraw) return
    await cancelAdminPromotion(withdraw.id, proof)
    toast.success(t('admin.pendingPromotions.withdrawn', 'Request withdrawn'))
    setWithdraw(null)
    void mutate()
  }

  return (
    <section className="space-y-2">
      <h2 className="text-card-title">{t('admin.pendingPromotions.title', 'Waiting to accept')}</h2>
      <ul className="divide-y rounded-md border">
        {rows.map((p) => (
          <li
            key={p.id}
            className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 text-body"
          >
            <span className="min-w-0 flex-1 break-words">
              <BreakText>{p.email}</BreakText>
            </span>
            <span className="text-muted-foreground">{roleName(t, p.role)}</span>
            <span className="text-muted-foreground">
              {t('admin.pendingPromotions.expires', 'Expires')} <RelativeTime date={p.expires_at} />
            </span>
            <Button size="sm" variant="outline" onClick={() => setWithdraw(p)}>
              {t('admin.pendingPromotions.withdraw', 'Withdraw')}
            </Button>
          </li>
        ))}
      </ul>
      <AdminConfirmDialog
        open={withdraw !== null}
        onOpenChange={(open) => !open && setWithdraw(null)}
        title={t('admin.pendingPromotions.withdrawTitle', 'Withdraw the request?')}
        description={t(
          'admin.pendingPromotions.withdrawBody',
          'The link sent to {email} stops working.',
          { email: withdraw?.email ?? '' }
        )}
        confirmLabel={t('admin.pendingPromotions.withdraw', 'Withdraw')}
        reasonPlaceholder={t('admin.pendingPromotions.withdrawReason', 'Sent to the wrong person')}
        destructive
        rideWindow
        fillReason
        requireCode
        onConfirm={confirm}
      />
    </section>
  )
}
