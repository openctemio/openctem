'use client'

import type { ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

import { Text } from './setup-parts'
import { ValueRows } from './snippet-block'

export type TroubleId =
  | 'waiting'
  | 'address'
  | 'certificate'
  | 'internet'
  | 'client'
  | 'document'
  | 'grant'
  | 'expired'
  | 'credentials'
  | 'empty'
  | 'tools'

interface TroubleListProps {
  endpoint: string
  /** The installation has its own certificate authority. */
  ownCertificate?: boolean
  /** The list is open; `entry` is the one that shows what to do. */
  open: boolean
  entry: TroubleId | null
  onChange: (open: boolean, entry: TroubleId | null) => void
  /** Opens another tab of the page; absent for a person who has only this one. */
  onOpenTab?: (tab: 'applications' | 'policy') => void
  /** Shows the sign-in for an application on another machine. */
  onOtherMachine?: () => void
}

/**
 * "It does not connect?": found by the message the person sees, each with what
 * to do. The messages are those of the server, letter by letter.
 */
export function TroubleList({
  endpoint,
  ownCertificate = false,
  open,
  entry,
  onChange,
  onOpenTab,
  onOtherMachine,
}: TroubleListProps) {
  const { t } = useTranslation()
  const items: { id: TroubleId; title: string; fix: string; extra?: ReactNode }[] = [
    {
      id: 'waiting',
      title: t('mcp.trouble.waiting', 'You pressed Allow, but the application still waits'),
      fix: t(
        'mcp.trouble.waitingFix',
        'Or the browser says it cannot open a page at http://localhost. The application runs on another machine than your browser, so the sign-in cannot get back to it.'
      ),
      extra: onOtherMachine && (
        <Button type="button" size="sm" onClick={onOtherMachine}>
          {t('mcp.trouble.waitingLink', 'Steps for another machine')}
        </Button>
      ),
    },
    {
      id: 'address',
      title: t(
        'mcp.trouble.address',
        '404, "There is no MCP server here", or 403, "Cross-origin request refused"'
      ),
      fix: t('mcp.trouble.addressFix', 'Wrong address. Use exactly this one:'),
      extra: (
        <>
          <ValueRows rows={[{ label: t('mcp.connect.address', 'Address'), value: endpoint }]} />
          <Text>
            {t(
              'mcp.connect.otherHost',
              'If your {product} API is on a different host, replace the URL accordingly.'
            )}
          </Text>
        </>
      ),
    },
    {
      id: 'certificate',
      title: t('mcp.trouble.certificate', 'The certificate is not trusted, or self-signed'),
      fix: ownCertificate
        ? t(
            'mcp.trouble.certificateOwn',
            'Do the step "Trust this installation\'s certificate", then restart the application. Never turn off its certificate check.'
          )
        : t(
            'mcp.trouble.certificateOther',
            'Ask your administrator which certificate this installation uses. Never turn off the certificate check of the application.'
          ),
    },
    {
      id: 'internet',
      title: t('mcp.trouble.internet', 'Claude on the web, desktop or phone cannot reach it'),
      fix: t(
        'mcp.trouble.internetFix',
        'It calls from the internet, even when it runs on your computer. The address must be reachable from there, on port 443. Claude Code calls from your computer.'
      ),
    },
    {
      id: 'client',
      title: t('mcp.trouble.client', 'The page "Cannot connect the application"'),
      fix: t(
        'mcp.trouble.clientFix',
        'The client id is wrong, or the return address is not the registered one. The port may differ, but 127.0.0.1 and localhost are two addresses and the part after the port must be the same.'
      ),
      extra: onOpenTab && (
        <Button type="button" size="sm" variant="outline" onClick={() => onOpenTab('applications')}>
          {t('mcp.trouble.clientLink', 'See the registered addresses')}
        </Button>
      ),
    },
    {
      id: 'document',
      title: t('mcp.trouble.document', 'The same page, for an application nobody registered'),
      fix: t(
        'mcp.trouble.documentFix',
        'This server could not read the description the application publishes on the internet. Ask an administrator to register the application, then use its client id.'
      ),
      extra: onOpenTab && (
        <Button type="button" size="sm" variant="outline" onClick={() => onOpenTab('applications')}>
          {t('mcp.trouble.documentLink', 'Open Applications')}
        </Button>
      ),
    },
    {
      id: 'grant',
      title: t('mcp.trouble.grant', 'invalid_grant'),
      fix: t('mcp.trouble.grantFix', 'The sign-in code works for 1 minute, once. Sign in again.'),
    },
    {
      id: 'expired',
      title: t('mcp.trouble.expired', '"This request is no longer available."'),
      fix: t(
        'mcp.trouble.expiredFix',
        'The page was open for more than 10 minutes. Sign in again.'
      ),
    },
    {
      id: 'credentials',
      title: t('mcp.trouble.credentials', '401, "Invalid credentials"'),
      fix: t(
        'mcp.trouble.credentialsFix',
        'The connection ended, or the key is wrong or expired. Sign in again, or make a new key.'
      ),
    },
    {
      id: 'empty',
      title: t('mcp.trouble.empty', 'It connects but sees 0 assets'),
      fix: t(
        'mcp.trouble.emptyFix',
        'The person who signed in is in no team that has assets, or the connection reads only their own data: check Connected apps.'
      ),
    },
    {
      id: 'tools',
      title: t('mcp.trouble.tools', 'Tools are missing'),
      fix: t(
        'mcp.trouble.toolsFix',
        'A tool shows only when you may use it, you allowed it, and your organization has it on. To allow more, disconnect and sign in again.'
      ),
      extra: onOpenTab ? (
        <Button type="button" size="sm" variant="outline" onClick={() => onOpenTab('policy')}>
          {t('mcp.trouble.toolsLink', 'Open Policy')}
        </Button>
      ) : (
        <Button asChild size="sm" variant="outline">
          <Link href="/settings/me/connected-apps">
            {t('mcp.connect.yourConnections', 'See and disconnect your connected applications')}
          </Link>
        </Button>
      ),
    },
  ]
  return (
    <Collapsible open={open} onOpenChange={(v) => onChange(v, v ? entry : null)}>
      <Card className="gap-0 py-0" id="mcp-trouble">
        <CollapsibleTrigger className="flex w-full items-center justify-between gap-3 px-6 py-4 text-start text-sm font-medium">
          {t('mcp.trouble.title', 'It does not connect?')}
          <ChevronDown
            className={cn('h-4 w-4 shrink-0 transition-transform', open && 'rotate-180')}
            aria-hidden
          />
        </CollapsibleTrigger>
        <CollapsibleContent>
          <CardContent className="space-y-3 pb-6">
            <Text>{t('mcp.trouble.choose', 'Choose what you see.')}</Text>
            <ul className="divide-y rounded-md border">
              {items.map((it) => {
                const shown = entry === it.id
                return (
                  <li key={it.id}>
                    <button
                      type="button"
                      aria-expanded={shown}
                      onClick={() => onChange(true, shown ? null : it.id)}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 px-3 py-2.5 text-start text-sm font-medium"
                    >
                      {it.title}
                      <ChevronDown
                        className={cn(
                          'text-muted-foreground size-4 shrink-0 transition-transform',
                          shown && 'rotate-180'
                        )}
                        aria-hidden
                      />
                    </button>
                    {shown && (
                      <div className="space-y-3 px-3 pb-3">
                        <Text>{it.fix}</Text>
                        {it.extra}
                      </div>
                    )}
                  </li>
                )
              })}
            </ul>
          </CardContent>
        </CollapsibleContent>
      </Card>
    </Collapsible>
  )
}
