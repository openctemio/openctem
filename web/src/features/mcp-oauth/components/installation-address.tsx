'use client'

import { useTranslation } from '@/context/i18n-provider'

import type { Installation } from '../lib/installation'
import { SnippetBlock } from './snippet-block'

/** The address applications must use, and a line when the page was opened at another one. */
export function InstallationAddress({ installation }: { installation: Installation }) {
  const { t } = useTranslation()
  return (
    <div className="space-y-2">
      <SnippetBlock
        label={t('mcp.address.title', 'Address of this installation')}
        code={installation.address}
      />
      {installation.openedAs && (
        <p className="text-muted-foreground text-xs">
          {t(
            'mcp.address.opened',
            'You opened this page as {opened}. Applications must use the address above.',
            { opened: installation.openedAs }
          )}
        </p>
      )}
    </div>
  )
}
