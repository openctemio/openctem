'use client'

import { Copy } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'

/** The base32 secret for manual entry, grouped for readability, with copy. */
export function SecretKey({ secret }: { secret: string }) {
  const { t } = useTranslation()
  const grouped = secret.match(/.{1,4}/g)?.join(' ') ?? secret
  return (
    <div className="flex w-full flex-col items-center gap-1">
      <span className="text-xs text-muted-foreground">
        {t('common.secretKey.manual', 'Or enter this key manually')}
      </span>
      <div className="flex items-center gap-1">
        <code className="[overflow-wrap:anywhere] rounded bg-muted px-2 py-1 font-mono text-xs">
          <BreakText>{grouped}</BreakText>
        </code>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t('common.secretKey.copy', 'Copy key')}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(secret)
              toast.success(t('common.secretKey.copied', 'Key copied'))
            } catch {
              toast.error(t('common.secretKey.copyFailed', 'Could not copy the key'))
            }
          }}
        >
          <Copy className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  )
}
