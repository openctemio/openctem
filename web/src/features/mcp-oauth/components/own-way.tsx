'use client'

import { useState } from 'react'
import { Plus } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { ChoiceGroup } from '@/components/ui/choice-group'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { GuidedStep, GuidedSteps, useOpenStep } from '@/features/shared/components/guided-step'

import { type McpConnection, type McpStatus, useMyReach, useOrgClients } from '../api/connections'
import { SKILLS_CLONE } from '../lib/client-setup'
import { CALLBACK_PORT } from '../lib/client-snippets'
import { computerAddresses } from '../lib/return-address'
import { SkillsDownload } from './client-setup'
import { ConnectionTest } from './connection-test'
import { NoAssetsNote } from './no-assets-note'
import { Folded, NextButton, Text } from './setup-parts'
import { SnippetBlock, ValueRows } from './snippet-block'
import type { TroubleId } from './trouble-list'

interface OwnWayProps {
  endpoint: string
  orgName: string
  /** Which ways to sign in the organization allows. */
  status?: Partial<McpStatus>
  mcpOff: boolean
  /** Reads the registered applications (owners and administrators). */
  canReadClients: boolean
  canRegister: boolean
  /** May change teams. */
  canJoin: boolean
  onRegister: () => void
  onTrouble: (id: TroubleId) => void
}

type WayBack = 'ssh' | 'paste' | 'https' | 'code'

/**
 * Connect an AI of one's own that runs somewhere in the network: register,
 * settings, data, sign in, check. A tick shows only what the server knows.
 */
export function OwnWay({
  endpoint,
  orgName,
  status,
  mcpOff,
  canReadClients,
  canRegister,
  canJoin,
  onRegister,
  onTrouble,
}: OwnWayProps) {
  const { t } = useTranslation()
  const clients = useOrgClients(canReadClients)
  const reach = useMyReach(true)
  const [picked, setPicked] = useState<{ id: string; of: number } | null>(null)
  const [mine, setMine] = useState<McpConnection[]>([])
  const [browser, setBrowser] = useState<'same' | 'other'>('same')
  const [back, setBack] = useState<WayBack>('ssh')

  // Newest first: right after registering, the steps go on with that one.
  const list = [...(clients.data?.data ?? [])].sort((a, b) =>
    b.created_at.localeCompare(a.created_at)
  )
  // A choice holds until another one is registered.
  const client =
    list.find((c) => picked?.of === list.length && c.client_id === picked.id) ?? list[0]
  const assets = reach.data?.visible_assets
  const fullData = reach.data?.full_data ?? false
  const connected = mine.some((c) =>
    client ? c.client_id === client.client_id : c.client_kind === 'organization'
  )
  const registered = !!client || connected
  const { current, stepProps, go } = useOpenStep([
    registered,
    connected,
    fullData || (assets ?? 0) > 0,
    connected,
    connected,
  ])
  const returnAddresses = client?.redirect_uris ?? computerAddresses(CALLBACK_PORT)
  const state = (done: boolean) => (done ? ('done' as const) : ('todo' as const))
  const browserTitle = t('mcp.own.browser', 'Where is your browser?')
  const wayBackTitle = t('mcp.own.wayBack', 'How does the sign-in get back?')
  const clientIdLabel = t('mcp.own.clientId', 'Client id')
  const command = t('mcp.steps.command', 'Command')

  const registerButton = (label: string, first: boolean) => (
    <Button type="button" size="sm" variant={first ? 'default' : 'outline'} onClick={onRegister}>
      <Plus aria-hidden />
      {label}
    </Button>
  )

  if (canReadClients && clients.isLoading) return <Skeleton className="h-40 w-full" />

  return (
    <div className="space-y-4" data-testid="mcp-own-way" data-step={current}>
      <GuidedSteps className="space-y-4">
        <GuidedStep
          as="li"
          n={1}
          id="mcp-own-1"
          title={t('mcp.own.register', 'Register the AI agent')}
          state={state(registered)}
          stateLabel={client?.name}
          {...stepProps(1)}
        >
          {client ? (
            <>
              {list.length > 1 && (
                <div className="space-y-2">
                  <Label htmlFor="mcp-own-which">
                    {t('mcp.own.which', 'Which one do you connect?')}
                  </Label>
                  <Select
                    value={client.client_id}
                    onValueChange={(id) => setPicked({ id, of: list.length })}
                  >
                    <SelectTrigger id="mcp-own-which" className="w-full sm:w-72">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {list.map((c) => (
                        <SelectItem key={c.client_id} value={c.client_id}>
                          {c.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              <ValueRows rows={[{ label: clientIdLabel, value: client.client_id }]} />
              <div className="flex flex-wrap gap-2">
                <NextButton onClick={() => go(2)} />
                {canRegister &&
                  registerButton(t('mcp.own.registerAnother', 'Register another'), false)}
              </div>
            </>
          ) : canRegister ? (
            <>
              <Text>
                {t(
                  'mcp.own.registerWhy',
                  'Register once to get a client id. The sign-in code is only sent to the addresses you list here.'
                )}
              </Text>
              {registerButton(t('mcp.own.register', 'Register the AI agent'), true)}
            </>
          ) : (
            <>
              <Text>
                {t(
                  'mcp.own.askAdmin',
                  'An owner or administrator of {org} registers it for you. Send them this:',
                  { org: orgName }
                )}
              </Text>
              <SnippetBlock
                label={t('mcp.own.message', 'Message')}
                code={[
                  t(
                    'mcp.own.messageText',
                    'Could you register an AI agent under Settings, Outside AI apps (MCP), Applications?\nReturn addresses:'
                  ),
                  ...returnAddresses,
                ].join('\n')}
              />
              <Text>
                {t('mcp.own.askedBack', 'They send you back the client id. It starts with octc_.')}
              </Text>
              <NextButton onClick={() => go(2)} />
            </>
          )}
        </GuidedStep>

        <GuidedStep
          as="li"
          n={2}
          id="mcp-own-2"
          title={t('mcp.own.settings', 'Fill in its settings')}
          state={state(connected)}
          {...stepProps(2)}
        >
          <ValueRows
            rows={[
              { label: t('mcp.connect.address', 'Address'), value: endpoint },
              client
                ? { label: clientIdLabel, value: client.client_id }
                : {
                    label: clientIdLabel,
                    value: t('mcp.own.clientIdLater', 'comes from step 1'),
                    plain: true,
                  },
              { label: t('mcp.own.returnAddress', 'Return address'), value: returnAddresses[0] },
              { label: t('mcp.own.transport', 'Transport'), value: 'streamable HTTP', plain: true },
            ]}
          />
          <Text>{t('mcp.own.wholeAddress', 'Copy the whole address, with /api/v1/mcp.')}</Text>
          {status?.require_dpop && (
            <Text>
              {t('mcp.own.dpop', 'Your organization only accepts an AI agent that supports DPoP.')}
            </Text>
          )}
          <Folded title={t('mcp.setup.skillsTitle', 'Add the skills')}>
            <Text>
              {t(
                'mcp.setup.own.byName',
                'Run this, then give your framework the folder openctem-skills/skills; the README there names the setting for Claude Agent SDK, Microsoft Agent Framework, LangChain and the OpenAI API.'
              )}
            </Text>
            <SnippetBlock label={command} code={SKILLS_CLONE} />
            <Folded title={t('mcp.setup.offline', 'Without internet access')}>
              <Text>
                {t(
                  'mcp.setup.own.skills',
                  'Unpack the file and give your framework the path of the folder skills. The README in the file names the setting for Claude Agent SDK, Microsoft Agent Framework, LangChain and the OpenAI API.'
                )}
              </Text>
              <SkillsDownload />
            </Folded>
            <Text>
              {t(
                'mcp.setup.noInstall',
                'Nothing can be installed? The connection offers the same instructions: tell the application to call the tool get_guide first.'
              )}
            </Text>
          </Folded>
          <NextButton onClick={() => go(3)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={3}
          id="mcp-own-3"
          title={t('mcp.own.data', 'Choose the data it sees')}
          state={state(fullData || (assets ?? 0) > 0)}
          stateLabel={
            fullData || assets === undefined
              ? undefined
              : t('mcp.steps.assets', '{count, plural, one {# asset} other {# assets}}', {
                  count: assets,
                })
          }
          warning={!fullData && assets === 0}
          {...stepProps(3)}
        >
          {fullData ? (
            <Text>{t('mcp.own.dataAll', 'It reads what you can read in the console.')}</Text>
          ) : assets === 0 ? (
            <NoAssetsNote of="connection" fullData={false} canJoin={canJoin} />
          ) : (
            <Text>
              {t('mcp.own.dataSome', 'It sees the assets of your teams and those you own.')}
            </Text>
          )}
          <NextButton onClick={() => go(4)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={4}
          id="mcp-own-4"
          title={t('mcp.own.signIn', 'Sign in')}
          state={state(connected)}
          {...stepProps(4)}
        >
          <Text>
            {t(
              'mcp.own.signInHow',
              'Start the AI agent. It opens or prints a link; open it, check it and choose Allow.'
            )}
          </Text>
          <div className="space-y-2">
            <Label>{browserTitle}</Label> {/* label-group-ok: heads the choice */}
            <ChoiceGroup
              label={browserTitle}
              value={browser}
              onValueChange={setBrowser}
              className="sm:max-w-md"
              options={[
                { value: 'same', label: t('mcp.own.sameMachine', 'Same machine') },
                { value: 'other', label: t('mcp.own.otherMachine', 'Another machine') },
              ]}
            />
          </div>
          {browser === 'same' ? (
            <Text>
              {t('mcp.own.sameHow', 'The browser returns by itself. Nothing more to do.')}
            </Text>
          ) : (
            <div className="space-y-3">
              <Label>{wayBackTitle}</Label> {/* label-group-ok: heads the choice */}
              <ChoiceGroup
                label={wayBackTitle}
                value={back}
                onValueChange={setBack}
                options={[
                  { value: 'ssh', label: t('mcp.own.ssh', 'Over SSH') },
                  { value: 'paste', label: t('mcp.own.paste', 'Paste the address') },
                  { value: 'https', label: t('mcp.own.https', 'An https address') },
                  {
                    value: 'code',
                    label: t('mcp.own.code', 'Enter a code'),
                    disabled: status?.device_flow_allowed === false,
                    disabledReason: t(
                      'mcp.own.codeOff',
                      'Your organization does not allow signing in with a code.'
                    ),
                  },
                ]}
              />
              {back === 'ssh' && (
                <>
                  <Text>
                    {t(
                      'mcp.own.sshHow',
                      'Run this on the machine with the browser, leave the window open, then open the link.'
                    )}
                  </Text>
                  <SnippetBlock
                    label={command}
                    code={`ssh -N -L ${CALLBACK_PORT}:127.0.0.1:${CALLBACK_PORT} you@your-server`}
                  />
                  <Text>
                    {t(
                      'mcp.own.sshPort',
                      '{port} is the port of the return address. If yours is another one, change both numbers.',
                      { port: CALLBACK_PORT }
                    )}
                  </Text>
                </>
              )}
              {back === 'paste' && (
                <Text>
                  {t(
                    'mcp.own.pasteHow',
                    'After Allow the next page does not load; that is normal. Copy its whole address and paste it into the AI agent within 1 minute. It needs a place to paste it. Never send this address to anyone.'
                  )}
                </Text>
              )}
              {back === 'https' && (
                <>
                  <Text>
                    {t(
                      'mcp.own.httpsHow',
                      'Register it with its https address, such as {example}. An IP address works too if your browser trusts its certificate. Registered addresses cannot be changed; register again instead.',
                      { example: 'https://assistant.example.com/callback' }
                    )}
                  </Text>
                  {canRegister &&
                    registerButton(t('mcp.own.registerAnother', 'Register another'), false)}
                </>
              )}
              {back === 'code' && (
                <>
                  <Text>
                    {t(
                      'mcp.own.codeHow',
                      'For an AI agent that can sign in with a code: it prints 8 letters, good for 10 minutes.'
                    )}
                  </Text>
                  <Button asChild size="sm" variant="outline">
                    <Link href="/oauth/device">{t('mcp.own.code', 'Enter a code')}</Link>
                  </Button>
                </>
              )}
            </div>
          )}
          <NextButton onClick={() => go(5)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={5}
          id="mcp-own-5"
          title={t('mcp.steps.check', 'Check')}
          state={state(connected)}
          {...stepProps(5)}
        >
          <ConnectionTest
            endpoint={endpoint}
            mcpOff={mcpOff}
            onRead={setMine}
            onTrouble={onTrouble}
          />
        </GuidedStep>
      </GuidedSteps>
      <p className="text-muted-foreground text-xs">
        {t('mcp.own.notTried', 'Not tried with a particular AI agent yet.')}
      </p>
    </div>
  )
}
