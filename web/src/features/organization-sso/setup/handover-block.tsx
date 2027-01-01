'use client'

/**
 * Hands the registration to whoever runs the company's directory: the message
 * is shared from a phone or copied, and can be read first.
 */

import { useState } from 'react'
import { Copy, Share2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { copyToClipboard } from '@/lib/clipboard'

import { PROVIDER_LABEL, type SSOProvider } from './types'

export function HandoverBlock({ provider, message }: { provider: SSOProvider; message: string }) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const [copied, setCopied] = useState(false)
  const [reading, setReading] = useState(false)

  const canShare =
    phone &&
    typeof navigator !== 'undefined' &&
    typeof navigator.share === 'function' &&
    navigator.canShare?.({ text: message }) === true

  const copy = async () => {
    const ok = await copyToClipboard(message)
    setCopied(ok)
    // Nothing was copied: show the text, to be selected by hand.
    if (!ok) setReading(true)
  }

  const share = async () => {
    try {
      await navigator.share({ text: message })
    } catch (err) {
      if ((err as { name?: string }).name !== 'AbortError') await copy()
    }
  }

  return (
    <div className="space-y-2">
      <p className="text-body">
        {t(
          'settings.ssoSetup.handover.who',
          'Someone else runs {provider} at your company? Send them the steps.',
          { provider: PROVIDER_LABEL[provider] }
        )}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {canShare && (
          <Button type="button" variant="outline" onClick={() => void share()}>
            <Share2 className="size-4" aria-hidden />
            {t('settings.ssoSetup.handover.share', 'Share instructions')}
          </Button>
        )}
        <Button type="button" variant="outline" onClick={() => void copy()}>
          <Copy className="size-4" aria-hidden />
          {canShare
            ? t('settings.ssoSetup.handover.copyShort', 'Copy')
            : t('settings.ssoSetup.handover.copy', 'Copy instructions to send')}
        </Button>
        <Button
          type="button"
          variant="link"
          aria-expanded={reading}
          onClick={() => setReading((v) => !v)}
        >
          {t('settings.ssoSetup.handover.read', 'Read it first')}
        </Button>
      </div>
      <p role="status" className="text-muted-foreground text-sm empty:hidden">
        {copied
          ? t('settings.ssoSetup.handover.copied', 'Copied. Paste it into a mail or chat.')
          : ''}
      </p>
      {reading && (
        <pre className="bg-muted rounded-md p-3 font-sans text-sm break-words whitespace-pre-wrap select-all">
          {message}
        </pre>
      )}
    </div>
  )
}
