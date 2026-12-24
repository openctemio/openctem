'use client'

import { Mail } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

import { useWorkEmailNotice } from '../api/use-work-email'

/**
 * One notice for administrators after the upgrade, until one of them decides
 * (server/docs/specs/personal-email.md). It is part of the page shell: import
 * nothing here that not every page needs.
 */
export function WorkEmailBanner({ className }: { className?: string }) {
  const { t } = useTranslation()
  const { due, saving, save } = useWorkEmailNotice()
  if (!due) return null
  return (
    <Alert
      data-testid="work-email-banner"
      className={cn('sm:items-center sm:[&>svg]:translate-y-0', className)}
    >
      <Mail aria-hidden="true" />
      <AlertDescription className="flex max-w-none flex-col gap-2 space-y-0 sm:flex-row sm:items-center">
        <span className="min-w-0 flex-1 break-words">{t('workEmail.notice')}</span>
        <span className="flex shrink-0 gap-2">
          <Button size="sm" disabled={saving} onClick={() => void save({ enabled: true })}>
            {t('workEmail.turnOn')}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={saving}
            onClick={() => void save({ dismiss_notice: true })}
          >
            {t('workEmail.notNow')}
          </Button>
        </span>
      </AlertDescription>
    </Alert>
  )
}
