'use client'

import * as React from 'react'
import { Check, Copy, Eye, EyeOff, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { copyToClipboard } from '@/lib/clipboard'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import { useShownSecret } from '../lib/use-shown-secret'

const DOTS = '********'

interface SecretValueRowProps {
  credentialId: string
  /** A hidden extra field; absent for the leaked secret itself. */
  field?: string
  masked?: string
}

/**
 * One stored value: dots, and an eye for a reader who holds
 * findings:credentials:reveal. Without that right there is no eye, only the
 * dots that say a value exists. The server checks the same right again.
 */
export function SecretValueRow({ credentialId, field, masked }: SecretValueRowProps) {
  const { t } = useTranslation()
  const canReveal = useHasPermission(Permission.CredentialsReveal)
  const { value, secondsLeft, isLoading, show, hide } = useShownSecret(credentialId, field)
  const [isCopied, setIsCopied] = React.useState(false)
  const isShown = value !== null

  const handleShow = async () => {
    try {
      await show()
    } catch (err) {
      toast.error(
        err instanceof ApiClientError && err.statusCode === 429
          ? t(
              'credentials.secret.limit',
              'You have shown many leaked passwords in a short time. Try again in 10 minutes.'
            )
          : getErrorMessage(err, t('credentials.secret.revealFailed', 'Could not show the value'))
      )
    }
  }

  const handleCopy = async () => {
    if (value === null) return
    if (!(await copyToClipboard(value))) {
      toast.error(t('credentials.secret.copyFailed', 'Could not copy to clipboard'))
      return
    }
    setIsCopied(true)
    toast.success(t('credentials.secret.copied', 'Copied. Clear the clipboard when you are done.'))
    setTimeout(() => setIsCopied(false), 2000)
  }

  return (
    <div>
      <div className="flex items-center gap-2">
        <Input
          type="text"
          value={isShown ? value : masked || DOTS}
          readOnly
          autoComplete="off"
          aria-label={
            isShown
              ? t('credentials.secret.valueAria', 'Secret value')
              : t('credentials.secret.maskedAria', 'Masked secret value')
          }
          data-testid={field ? `leaked-field-${field}` : 'leaked-secret-value'}
          className={cn('font-mono text-sm flex-1', !isShown && 'tracking-wider')}
        />
        {canReveal && isShown && (
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            onClick={handleCopy}
            aria-label={
              isCopied
                ? t('credentials.secret.copiedAria', 'Copied to clipboard')
                : t('credentials.secret.copyAria', 'Copy secret')
            }
          >
            {isCopied ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
          </Button>
        )}
        {canReveal && (
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            onClick={isShown ? hide : handleShow}
            disabled={isLoading}
            aria-label={
              isShown
                ? t('credentials.secret.hide', 'Hide')
                : t('credentials.secret.reveal', 'Show')
            }
          >
            {isLoading ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : isShown ? (
              <EyeOff className="h-4 w-4" />
            ) : (
              <Eye className="h-4 w-4" />
            )}
          </Button>
        )}
      </div>
      {isShown && (
        <p className="mt-1 text-xs text-muted-foreground tabular-nums">
          {t('credentials.secret.hidesIn', 'Hides in {seconds} s. Written to the audit log.', {
            seconds: secondsLeft,
          })}
        </p>
      )}
    </div>
  )
}
