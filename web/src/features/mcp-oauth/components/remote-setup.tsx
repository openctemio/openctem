'use client'

import { useMemo } from 'react'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'

import { buildSnippets } from '../lib/client-snippets'
import { SnippetBlock } from './snippet-block'

/**
 * Sign-in for an application whose browser is on another machine: a device
 * code, pasting the redirect back, or forwarding the callback port over SSH.
 */
export function RemoteSetup({
  endpoint,
  deviceUrl,
  connection,
}: {
  endpoint: string
  deviceUrl: string
  /** The name the application keeps the connection under. */
  connection?: string
}) {
  const { t } = useTranslation()
  const s = useMemo(
    () => buildSnippets(endpoint, undefined, connection),
    [endpoint, connection]
  )
  const commands = t('mcp.connect.commands', 'Commands')
  const step = (text: string) => <p className="text-muted-foreground text-sm">{text}</p>

  return (
    <div className="space-y-5">
      {step(
        t(
          'mcp.connect.remote.intro',
          'When the application runs in an SSH session, a container or another machine, the browser sign-in cannot return to it. Use one of these.'
        )
      )}
      <section className="space-y-2">
        <h3 className="text-sm font-medium">
          {t('mcp.connect.remote.deviceTitle', '1. Sign in with a code (any client)')}
        </h3>
        {step(
          t(
            'mcp.connect.remote.deviceStep',
            'Run the application through this bridge. It prints a code: open {url} on any device where you are signed in, type the code, check where the request came from, and allow it.',
            { url: deviceUrl }
          )
        )}
        <SnippetBlock label={commands} code={s.deviceBridge} />
        <SnippetBlock
          label={t('mcp.connect.remote.deviceConfig', 'As an MCP server entry')}
          code={s.deviceBridgeJson}
        />
        <Link href="/oauth/device" className="text-sm underline underline-offset-4">
          {t('mcp.connect.remote.enterCode', 'Enter a code now')}
        </Link>
      </section>
      <section className="space-y-2">
        <h3 className="text-sm font-medium">
          {t('mcp.connect.remote.pasteTitle', '2. Paste the address back (Claude Code)')}
        </h3>
        {step(
          t(
            'mcp.connect.remote.pasteStep',
            'Claude Code prints the sign-in link instead of opening a browser. Open it on your computer, allow, then copy the address of the page that fails to load (it starts with http://localhost) and paste it into the terminal.'
          )
        )}
        <SnippetBlock label={commands} code={s.claudeCodeRemote} />
      </section>
      <section className="space-y-2">
        <h3 className="text-sm font-medium">
          {t('mcp.connect.remote.sshTitle', '3. Forward the sign-in port over SSH')}
        </h3>
        {step(
          t(
            'mcp.connect.remote.sshStep',
            'Connect with the port forwarded and give the client the same fixed port. The browser on your computer then reaches the client on the server.'
          )
        )}
        <SnippetBlock label={commands} code={s.sshForward} />
      </section>
      <p className="text-muted-foreground text-xs">
        {t(
          'mcp.connect.remote.ci',
          'For CI jobs or containers with nobody at the keyboard, choose "In a job without a person" above.'
        )}
      </p>
    </div>
  )
}
