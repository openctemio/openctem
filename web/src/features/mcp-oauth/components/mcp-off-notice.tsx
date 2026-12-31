'use client'

import { CircleOff } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'

/**
 * While the organization's MCP switch is Off, no AI application or key can use
 * the server: the Connect commands and a new key would look usable and not be.
 * This says so at the top of the page and names the way on: an owner turns it
 * on under Policy (the button), anyone else asks an owner.
 */
export function McpOffNotice({
  canTurnOn,
  onOpenPolicy,
  commands = true,
}: {
  /** The reader may change the MCP policy (owner). */
  canTurnOn: boolean
  onOpenPolicy: () => void
  /** The page shows commands below. */
  commands?: boolean
}) {
  const { t } = useTranslation()
  return (
    <Alert data-slot="mcp-off-notice">
      <CircleOff aria-hidden />
      <AlertTitle>{t('mcp.off.title', 'MCP is turned off for this organization')}</AlertTitle>
      <AlertDescription>
        <p>
          {commands
            ? t(
                'mcp.off.body',
                'Keys and connections made now are refused until it is turned on. The commands below will not work yet.'
              )
            : t('mcp.off.short', 'No AI application can connect until it is turned on.')}
        </p>
        <div className="mt-3">
          {canTurnOn ? (
            <Button size="sm" onClick={onOpenPolicy}>
              {t('mcp.off.turnOn', 'Turn on in Policy')}
            </Button>
          ) : (
            <p className="text-muted-foreground text-sm">
              {t('mcp.off.askOwner', 'Ask an owner of the organization to turn it on.')}
            </p>
          )}
        </div>
      </AlertDescription>
    </Alert>
  )
}
