'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { Check, Copy, Download } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'

interface RecoveryCodesPanelProps {
  codes: string[]
  /** Used in the downloaded file name and header, e.g. the account email. */
  accountLabel?: string
}

/**
 * Shows freshly issued two-factor recovery codes once, with copy and download.
 * The server keeps only hashes, so this is the only time they can be read.
 */
export function RecoveryCodesPanel({ codes, accountLabel }: RecoveryCodesPanelProps) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)

  const text = [
    accountLabel
      ? t('auth.mfa.recoveryFileTitleFor', '{product} two-factor recovery codes for {account}', {
          account: accountLabel,
        })
      : t('auth.mfa.recoveryFileTitle', '{product} two-factor recovery codes'),
    t('auth.mfa.recoveryFileGenerated', 'Generated {time}', { time: new Date().toISOString() }),
    t('auth.mfa.recoveryFileNote', 'Each code works once. Keep them somewhere safe.'),
    '',
    ...codes,
    '',
  ].join('\n')

  async function copy() {
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
      setCopied(true)
      toast.success(t('auth.mfa.recoveryCopied', 'Recovery codes copied'))
      setTimeout(() => setCopied(false), 2000)
    } catch {
      toast.error(
        t('auth.mfa.recoveryCopyFailed', 'Could not copy. Select the codes and copy them manually.')
      )
    }
  }

  function download() {
    const blob = new Blob([text], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'openctem-recovery-codes.txt'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-3">
      <ul
        aria-label={t('auth.mfa.recoveryCodesLabel', 'Recovery codes')}
        className="grid grid-cols-2 gap-x-6 gap-y-1.5 rounded-md border bg-muted/40 p-4"
      >
        {codes.map((c) => (
          <li key={c} className="font-mono text-sm tabular-nums">
            {c}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" onClick={copy}>
          {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
          {t('auth.mfa.recoveryCopy', 'Copy')}
        </Button>
        <Button type="button" variant="outline" size="sm" onClick={download}>
          <Download className="h-4 w-4" />
          {t('auth.mfa.recoveryDownload', 'Download')}
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">
        {t(
          'auth.mfa.recoveryShownOnce',
          'Each code signs you in once if you lose your authenticator. They will not be shown again.'
        )}
      </p>
    </div>
  )
}
