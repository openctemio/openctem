'use client'

import { useTranslation } from '@/context/i18n-provider'
import type { ApiApproval } from '../types'

/**
 * What the AI application that asked for a false positive had read of the
 * finding's evidence (`ai_read`). Fixed sentences chosen by value; nothing on
 * a request without it, or with a value this version does not know.
 */
export function AIReadNote({ approval }: { approval: Pick<ApiApproval, 'ai_read'> }) {
  const { t } = useTranslation()
  const text = {
    read: t('findings.approvals.aiRead.read', 'AI read the evidence'),
    read_suspicious: t('findings.approvals.aiRead.read', 'AI read the evidence'),
    none_stored: t('findings.approvals.aiRead.noneStored', 'No evidence is stored'),
    not_available: t(
      'findings.approvals.aiRead.notAvailable',
      'AI was not allowed to see the evidence'
    ),
    unknown: t('findings.approvals.aiRead.unknown', 'Not known whether AI read the evidence'),
  }
  const note = approval.ai_read && text[approval.ai_read]
  if (!note) return null
  return (
    <div className="grid gap-1 text-sm" data-testid="approval-ai-read">
      <p className="text-muted-foreground">{note}</p>
      {approval.ai_read === 'read_suspicious' && (
        <p className="font-medium">
          {t(
            'findings.approvals.aiRead.orders',
            "This finding's content has text that gives orders to AI"
          )}
        </p>
      )}
    </div>
  )
}
