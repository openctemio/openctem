'use client'

import type { ReactNode } from 'react'
import { AlertTriangle, Download, Info } from 'lucide-react'

import Link from '@/components/link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PLATFORM_CA_DOWNLOAD_PATH } from '@/features/sensors/components/platform-ca-panel'

import { buildSetup } from '../lib/client-setup'
import { buildSnippets, CALLBACK_PORT } from '../lib/client-snippets'
import { DEFAULT_NAME } from '../lib/connection-name'
import { CERTIFICATE_FILE, fingerprintGroups, type Installation } from '../lib/installation'
import {
  COPY_CERTIFICATE,
  forwardCommand,
  forwardedSignIn,
  OPENCODE_PORT,
  reachCommand,
  shareLocalAddress,
  signInCommands,
  trustCommand,
  type TriedElsewhere,
} from '../lib/other-machine'
import { SignInWayChoice, useSignInWay, type SignInWay } from './machine-choice'
import { Folded, PasteBack, Text, Warning } from './setup-parts'
import { SnippetBlock } from './snippet-block'

/** What the steps for an application on another machine are made of. */

function Answer({ says, children }: { says: ReactNode; children: ReactNode }) {
  return (
    <li className="space-y-3 border-t py-3 last:pb-0">
      <p className="text-sm font-medium">{says}</p>
      {children}
    </li>
  )
}

/** One command, and what to do for each answer it can give. */
export function CheckMachine({
  id,
  installation,
}: {
  id: TriedElsewhere
  installation: Installation
}) {
  const { t } = useTranslation()
  const { address, privateCA } = installation
  const command = t('mcp.steps.command', 'Command')
  return (
    <>
      <Text>
        {t(
          'mcp.machine.onlySignIn',
          'Only the sign-in needs a browser. Afterwards that machine calls {product} itself, so check it first.'
        )}
      </Text>
      <Text>{t('mcp.machine.checkHow', 'Open a terminal on that machine and run:')}</Text>
      <SnippetBlock label={command} code={reachCommand(address)} />
      <ul>
        <Answer says={<code>200</code>}>
          <Text>{t('mcp.machine.ready', 'That machine is ready. Choose Next.')}</Text>
        </Answer>
        {/* i18n-ok: what curl prints */}
        <Answer says={<code>SSL certificate problem</code>}>
          {privateCA.length > 0 ? (
            <>
              <Text>
                {t(
                  'mcp.machine.untrusted',
                  "That machine does not trust this installation's certificate yet. Download it to the computer you sit at:"
                )}
              </Text>
              <Button asChild variant="outline" size="sm">
                <a href={PLATFORM_CA_DOWNLOAD_PATH} download={CERTIFICATE_FILE}>
                  <Download aria-hidden />
                  {t('mcp.trust.download', 'Download the certificate')}
                </a>
              </Button>
              <Folded title={t('mcp.machine.compare', 'Compare the certificate')}>
                <Text>
                  {t(
                    'mcp.trust.compare',
                    'Compare it with the one your administrator gives you. Stop if they differ.'
                  )}
                </Text>
                {privateCA.map((f) => (
                  <SnippetBlock
                    key={f}
                    label={t('mcp.trust.sha', 'SHA-256 of the certificate')}
                    code={fingerprintGroups(f)}
                  />
                ))}
              </Folded>
              <SnippetBlock
                label={t('mcp.machine.copyOver', 'Copy it to that machine')}
                code={COPY_CERTIFICATE}
              />
              <SnippetBlock
                label={t('mcp.machine.trust', 'Then, on that machine (bash)')}
                code={trustCommand(id)}
              />
              <Text>
                {t('mcp.machine.reopen', 'Open its terminal again, and run the check again.')}
              </Text>
            </>
          ) : (
            <Text>
              {t(
                'mcp.trouble.certificateOther',
                'Ask your administrator which certificate this installation uses. Never turn off the certificate check of the application.'
              )}
            </Text>
          )}
        </Answer>
        <Answer
          says={t('mcp.machine.noAnswer', '{message}, or no answer', {
            message: 'Could not resolve host',
          })}
        >
          <Text>
            {t(
              'mcp.machine.noWay',
              'That machine cannot reach {address}. Ask whoever runs your network to open the way.',
              { address }
            )}
          </Text>
        </Answer>
      </ul>
    </>
  )
}

/** The address of the failed page goes back by hand. */
export function PasteSignIn({
  id,
  endpoint,
  connection = DEFAULT_NAME,
}: {
  id: 'claude-code' | 'codex'
  endpoint: string
  /** The name the application keeps the connection under. */
  connection?: string
}) {
  const { t } = useTranslation()
  const claude = id === 'claude-code'
  return (
    <>
      <Text>
        {t(
          'mcp.machine.terminal',
          'Run this on that machine. It needs a terminal you can type into, for example one opened with ssh -t or docker exec -it.'
        )}
      </Text>
      <SnippetBlock
        label={t('mcp.connect.commands', 'Commands')}
        code={signInCommands(id, endpoint, connection)}
      />
      <PasteBack
        before={t(
          'mcp.machine.openLink',
          'Copy the link it prints, open it in the browser of the computer you sit at, and choose Allow.'
        )}
        hint={!claude && t('mcp.machine.hidden', 'Codex does not show what you paste.')}
      >
        {claude && (
          <Text>
            {t('mcp.machine.done', 'When it says {word}, you are done.', { word: 'Authenticated' })}
          </Text>
        )}
      </PasteBack>
      {claude && (
        <Text>
          {t(
            'mcp.machine.inside',
            'Claude already runs there with {server} added? In it, type /mcp, choose {server}, then Authenticate, and paste the address the same way.',
            { server: connection }
          )}
        </Text>
      )}
    </>
  )
}

/** Claude Code: the ways to sign in side by side, and the steps of one. */
export function ClaudeSignIn({
  endpoint,
  deviceUrl,
  connection = DEFAULT_NAME,
  codeAllowed,
}: {
  endpoint: string
  deviceUrl: string
  connection?: string
  /** The organization lets people sign in with a code. */
  codeAllowed: boolean
}) {
  const { t } = useTranslation()
  const [way, setWay] = useSignInWay(codeAllowed)
  const { connect, removeEntry } = buildSetup(endpoint, undefined, connection)['claude-code']
  const steps: Record<SignInWay, ReactNode> = {
    paste: <PasteSignIn id="claude-code" endpoint={endpoint} connection={connection} />,
    ssh: (
      <>
        <SnippetBlock
          label={t('mcp.machine.forwardFrom', 'On the computer you sit at')}
          code={forwardCommand(CALLBACK_PORT)}
        />
        <Text>
          {t(
            'mcp.machine.addedBefore',
            'Is {server} already added there? In that SSH session, remove it first:',
            { server: connection }
          )}
        </Text>
        <SnippetBlock label={t('mcp.steps.command', 'Command')} code={removeEntry!} />
        <SnippetBlock
          label={t('mcp.machine.forwardIn', 'In that SSH session')}
          code={forwardedSignIn(endpoint, connection)}
        />
        <ForwardDone />
      </>
    ),
    there: (
      <>
        <Text>
          {t(
            'mcp.machine.there',
            'Do all of it on that machine: run this in its terminal, and choose Allow in the browser that opens there. The sign-in gets back by itself.'
          )}
        </Text>
        <SnippetBlock label={t('mcp.connect.commands', 'Commands')} code={connect!} />
      </>
    ),
    code: (
      <Bridge
        endpoint={endpoint}
        deviceUrl={deviceUrl}
        connection={connection}
        allowed={codeAllowed}
      />
    ),
  }
  return (
    <>
      <SignInWayChoice value={way} onChange={setWay} codeAllowed={codeAllowed} />
      {steps[way]}
      <Text>
        {t(
          'mcp.machine.job',
          'Nobody at the keyboard, as in a CI job? Choose "A job without a person" above.'
        )}
      </Text>
    </>
  )
}

function ForwardDone() {
  const { t } = useTranslation()
  return (
    <Text>
      {t(
        'mcp.machine.forwardDone',
        'Open the link on the computer you sit at and choose Allow. The page then says it worked.'
      )}
    </Text>
  )
}

/** The sign-in with a code, through a bridge that any application can start. */
function Bridge({
  endpoint,
  deviceUrl,
  connection,
  allowed,
}: {
  endpoint: string
  deviceUrl: string
  connection?: string
  allowed: boolean
}) {
  const { t } = useTranslation()
  const s = buildSnippets(endpoint, undefined, connection)
  if (!allowed) {
    return (
      <Text>
        {t('mcp.own.codeOff', 'Your organization does not allow signing in with a code.')}
      </Text>
    )
  }
  return (
    <>
      <Text>
        {t('mcp.machine.bridgeNeeds', 'Needs npm, and that machine must reach the internet.')}
      </Text>
      <SnippetBlock label={t('mcp.steps.command', 'Command')} code={s.deviceBridge} />
      <SnippetBlock
        label={t('mcp.connect.remote.deviceConfig', 'As an MCP server entry')}
        code={s.deviceBridgeJson}
      />
      <Text>
        {t(
          'mcp.machine.bridgeCode',
          'It prints a code. Open {url} where you are signed in, type the code, check where the request came from, and allow it.',
          { url: deviceUrl }
        )}
      </Text>
      <Button asChild size="sm" variant="outline">
        <Link href="/oauth/device">{t('mcp.connect.remote.enterCode', 'Enter a code now')}</Link>
      </Button>
    </>
  )
}

/** The end of the sign-in of OpenCode, which returns to a fixed port. */
export function ForwardSignIn({
  endpoint,
  connection,
}: {
  endpoint: string
  connection?: string
}) {
  const { t } = useTranslation()
  return (
    <>
      <SnippetBlock
        label={t('mcp.machine.forwardFrom', 'On the computer you sit at')}
        code={forwardCommand(OPENCODE_PORT)}
      />
      <SnippetBlock
        label={t('mcp.machine.forwardIn', 'In that SSH session')}
        code={signInCommands('opencode', endpoint, connection)}
      />
      <ForwardDone />
    </>
  )
}

/** Said before the steps: what has to be so before they can work at all. */
export function MachineNotes({ id, address }: { id: TriedElsewhere; address: string }) {
  const { t } = useTranslation()
  const share = shareLocalAddress(address)
  return (
    <>
      {id === 'codex' && (
        <Alert>
          <Info aria-hidden />
          <AlertDescription>
            {t(
              'mcp.machine.codexReads',
              'The {product} server must be able to read chatgpt.com before you can allow Codex.'
            )}
          </AlertDescription>
        </Alert>
      )}
      {id === 'opencode' && (
        <Warning>
          {t(
            'mcp.machine.openCodeFirst',
            'An administrator must register OpenCode first, with the return address in step 2, and give you the client id.'
          )}
        </Warning>
      )}
      {share && (
        <>
          <Warning>
            {t(
              'mcp.machine.localAddress',
              'This address exists only on the machine that runs {product}. That machine must see the same address: from the computer where this page opens, connect to it with this command and keep the SSH session open while you use it.'
            )}
          </Warning>
          <SnippetBlock label={t('mcp.steps.command', 'Command')} code={share} />
        </>
      )}
    </>
  )
}

/** An application whose steps on another machine nobody has run. */
export function NotTriedElsewhere({
  name,
  endpoint,
  deviceUrl,
  connection,
  codeAllowed,
  onUseTried,
}: {
  name: string
  endpoint: string
  deviceUrl: string
  connection?: string
  codeAllowed: boolean
  onUseTried: () => void
}) {
  const { t } = useTranslation()
  return (
    <div className="space-y-6">
      <Alert>
        <AlertTriangle className="text-warning" aria-hidden />
        <AlertDescription className="space-y-3">
          <p className="text-foreground font-medium">
            {t('mcp.machine.notTried', 'We have not tried {name} on another machine.', { name })}
          </p>
          <p>
            {t(
              'mcp.machine.useTried',
              'On that machine, use Claude Code. We ran its steps from start to end.'
            )}
          </p>
          <Button type="button" size="sm" variant="outline" onClick={onUseTried}>
            {t('mcp.machine.useClaude', 'Use Claude Code')}
          </Button>
        </AlertDescription>
      </Alert>
      <Folded title={t('mcp.machine.bridge', 'The bridge mcp-remote, sign in with a code')}>
        <Text>
          {t('mcp.machine.bridgeTried', 'We ran the bridge by itself, not inside {name}.', {
            name,
          })}
        </Text>
        <Bridge
          endpoint={endpoint}
          deviceUrl={deviceUrl}
          connection={connection}
          allowed={codeAllowed}
        />
      </Folded>
    </div>
  )
}
