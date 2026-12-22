'use client'

import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { copyToClipboard } from '@/lib/clipboard'
import { useTranslation } from '@/context/i18n-provider'

/**
 * A read-only value with a copy button: what an operator registers at an
 * identity provider or publishes in DNS (an address, a claim name, a TXT
 * record). The one copy field of the SSO setup; the label is optional when
 * the value sits in a sentence that already names it.
 */
export function CopyableValue({
  label,
  value,
  caption,
}: {
  label: string
  value: string
  /** The technical name, small, after the label (for example "Entity ID"). */
  caption?: string
}) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <div className="min-w-0 space-y-1">
      <Label className="text-cap text-muted-foreground">
        {label}
        {caption && <span className="ms-1.5 opacity-70">{caption}</span>}
      </Label>
      <div className="flex items-center gap-2">
        <code
          className="min-w-0 flex-1 truncate rounded bg-muted px-2 py-1 font-mono text-code"
          title={value}
        >
          {value}
        </code>
        <Button
          type="button"
          size="icon"
          variant="ghost"
          aria-label={t('admin.copyableUrl.copy', 'Copy {label}', { label })}
          onClick={async () => {
            await copyToClipboard(value)
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          }}
        >
          {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
        </Button>
      </div>
    </div>
  )
}
