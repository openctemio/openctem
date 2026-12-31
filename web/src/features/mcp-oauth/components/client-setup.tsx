'use client'

import { useState, type ReactNode } from 'react'
import { AlertTriangle, Download, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { GuidedStep, GuidedSteps, useOpenStep } from '@/features/shared/components/guided-step'

import { downloadSkills } from '../api/download-skills'
import {
  APPLICATION_IDS,
  APPLICATION_NAMES,
  BY_NAME,
  buildSetup,
  FROM_INTERNET,
  OPENCODE_RETURN_ADDRESS,
  SELF_DESCRIBED,
  SKILL_NAMES,
  TRIED_VERSIONS,
  type ApplicationId,
} from '../lib/client-setup'
import { DEFAULT_NAME } from '../lib/connection-name'
import type { Installation } from '../lib/installation'
import { triedElsewhere } from '../lib/other-machine'
import { ApplicationList } from './application-list'
import { ConnectionTest } from './connection-test'
import { InstallationAddress } from './installation-address'
import { MachineChoice, useMachine, type Machine } from './machine-choice'
import {
  CheckMachine,
  ClaudeSignIn,
  ForwardSignIn,
  MachineNotes,
  NotTriedElsewhere,
  PasteSignIn,
} from './other-machine'
import { RegisteredWay, useRegisteredId, type RegisterAccess } from './registered-way'
import { Folded, NextButton, Text } from './setup-parts'
import { SnippetBlock } from './snippet-block'
import type { TroubleId } from './trouble-list'
import { TrustCertificate } from './trust-certificate'

interface ClientSetupProps {
  installation: Installation
  /** Names of the person's applications that have to be connected again. */
  toReconnect?: string[]
  /** Who may register an application that does not describe itself. */
  access: RegisterAccess
  mcpOff?: boolean
  /** The name the application keeps the connection under. */
  connection?: string
  /** The chosen organization, for a person in several: the steps name it. */
  organization?: string
  /** The organization lets people sign in with a code. */
  codeAllowed?: boolean
  /** Counts how often the person was led straight to the sign-in. */
  signInAgain?: number
  onTrouble?: (id: TroubleId) => void
  /** Shows the sign-in for an application on another machine. */
  onOtherMachine?: () => void
  /** Stands under the list of applications, on a phone after the steps. */
  children?: ReactNode
}

/** The applications of this list; an AI of one's own has its own steps. */
type ListedId = Exclude<ApplicationId, 'own'>
const LISTED = APPLICATION_IDS.filter((a): a is ListedId => a !== 'own')

/** The skills as one file, or as one file for each of `skills`. */
export function SkillsDownload({ skills }: { skills?: readonly string[] }) {
  const { t } = useTranslation()
  // The label of the download that runs, if one does.
  const [busy, setBusy] = useState<string | null>(null)
  const save = async (label: string, skill?: string) => {
    setBusy(label)
    try {
      await downloadSkills(skill)
    } catch {
      toast.error(t('mcp.setup.downloadFailed', 'Could not download the skills. Try again.'))
    } finally {
      setBusy(null)
    }
  }
  const files: { label: string; skill?: string }[] = skills
    ? skills.map((s) => ({ label: s, skill: s }))
    : [{ label: t('mcp.setup.download', 'Download the skills') }]
  return (
    <div className="flex flex-wrap gap-2">
      {files.map(({ label, skill }) => (
        <Button
          key={label}
          type="button"
          variant="outline"
          size="sm"
          disabled={busy !== null}
          onClick={() => save(label, skill)}
        >
          {busy === label ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          ) : (
            <Download className="h-4 w-4" aria-hidden />
          )}
          {label}
        </Button>
      ))}
    </div>
  )
}

/**
 * The person picks an application and sees only its steps: trust the
 * certificate where the installation has its own, connect, add the skills,
 * check, and folded below them update and remove. An application that cannot
 * reach this installation says so first and keeps its steps folded.
 */
export function ClientSetup({
  installation,
  toReconnect,
  access,
  mcpOff = false,
  connection = DEFAULT_NAME,
  organization,
  codeAllowed = true,
  signInAgain = 0,
  onTrouble,
  onOtherMachine,
  children,
}: ClientSetupProps) {
  const { t } = useTranslation()
  const [id, setId] = useState<ListedId>('claude-code')
  const [machine, setMachine] = useMachine()
  // Being led to the sign-in holds until the person chooses something else.
  const [chosenAt, setChosenAt] = useState(0)
  const choose = (application: ListedId) => {
    setId(application)
    setChosenAt(signInAgain)
  }
  const nameOf = (a: ListedId) => {
    if (a === 'other') return t('mcp.setup.other', 'Another application')
    if (a === 'claude-app') return t('mcp.setup.claudeApp.name', 'Claude app (web, desktop)')
    return APPLICATION_NAMES[a]
  }
  return (
    <div className="grid items-start gap-5 lg:grid-cols-[17rem_minmax(0,1fr)] lg:grid-rows-[auto_1fr]">
      <Card>
        <CardContent>
          <ApplicationList
            applications={LISTED.map((a) => ({
              id: a,
              name: nameOf(a),
              fromInternet: FROM_INTERNET.includes(a),
            }))}
            value={id}
            onChange={choose}
            limit={
              installation.unreachable ??
              (installation.privateCA.length > 0 ? 'certificate' : undefined)
            }
          />
        </CardContent>
      </Card>
      <Card className="lg:row-span-2">
        <CardContent className="space-y-6">
          {!FROM_INTERNET.includes(id) && (
            <MachineChoice
              name={nameOf(id)}
              value={machine}
              onChange={(m) => {
                setMachine(m)
                setChosenAt(signInAgain)
              }}
            />
          )}
          {machine === 'here' || FROM_INTERNET.includes(id) || triedElsewhere(id) ? (
            <ApplicationSteps
              key={`${id} ${machine} ${signInAgain}`}
              id={id}
              name={nameOf(id)}
              machine={machine}
              installation={installation}
              toReconnect={toReconnect}
              access={access}
              mcpOff={mcpOff}
              connection={connection}
              organization={organization}
              codeAllowed={codeAllowed}
              startAtSignIn={signInAgain > chosenAt}
              onTrouble={onTrouble}
              onOtherMachine={onOtherMachine}
            />
          ) : (
            <NotTriedElsewhere
              name={nameOf(id)}
              endpoint={installation.endpoint}
              deviceUrl={installation.deviceUrl}
              connection={connection}
              codeAllowed={codeAllowed}
              onUseTried={() => choose('claude-code')}
            />
          )}
        </CardContent>
      </Card>
      {children}
    </div>
  )
}

function ApplicationSteps({
  id,
  name,
  machine,
  installation,
  toReconnect,
  access,
  mcpOff,
  connection = DEFAULT_NAME,
  organization,
  codeAllowed = true,
  startAtSignIn,
  onTrouble,
  onOtherMachine,
}: Omit<ClientSetupProps, 'children' | 'signInAgain'> & {
  id: ListedId
  name: string
  machine: Machine
  startAtSignIn: boolean
}) {
  const { t } = useTranslation()
  const { endpoint, deviceUrl, privateCA } = installation
  const cannotReach = FROM_INTERNET.includes(id) ? installation.unreachable : undefined
  // Trusting a certificate on this computer changes nothing for an application
  // that calls from somewhere else.
  const elsewhere = machine === 'other' && triedElsewhere(id) ? id : undefined
  const trust = privateCA.length > 0 && !FROM_INTERNET.includes(id) && !elsewhere
  const first = trust || elsewhere ? 2 : 1
  // Any connection may be another application's: no tick is drawn here. With
  // no step left to do, every step starts folded.
  const { stepProps, go } = useOpenStep(
    Array(first + 2).fill(cannotReach !== undefined),
    startAtSignIn ? first : undefined
  )
  const registeredId = useRegisteredId(access, id === 'opencode' ? name : undefined)
  const code = buildSetup(endpoint, registeredId, connection)[id]
  // Connections made before each organization had its own carry the plain name.
  const earlier = buildSetup(endpoint)[id].removeConnection
  const commands = t('mcp.connect.commands', 'Commands')
  const config = t('mcp.connect.configuration', 'Configuration')
  const address = (
    <SnippetBlock
      label={
        organization
          ? t('mcp.connect.addressOf', 'Copy the address of {org}', { org: organization })
          : t('mcp.connect.address', 'Address')
      }
      code={endpoint}
    />
  )

  const mustSay = organization && (
    <Text>
      {t('mcp.connect.pageMustSay', 'The page that opens must say {org}.', { org: organization })}
    </Text>
  )

  const connectText: Record<ListedId, string> = {
    'claude-code': t(
      'mcp.connect.claudeCode.step',
      'Run these on the computer where your browser is, in bash, zsh or PowerShell 7.3 or later. The second command opens the sign-in page: it shows what the application may do, and you allow it or not.'
    ),
    'claude-app': organization
      ? t(
          'mcp.setup.claudeApp.connectNamed',
          'Open Customize, Connectors, choose Add custom connector. Name it {product} {org}, paste this address, then choose Connect. Claude calls the address from the internet, so it must be reachable from there.',
          { org: organization }
        )
      : t(
          'mcp.setup.claudeApp.connect',
          'Open Customize, Connectors, choose Add custom connector and paste this address. Then choose Connect. Claude calls the address from the internet, so it must be reachable from there.'
        ),
    codex: t(
      'mcp.setup.codex.connect',
      'Run this in a terminal. Codex opens the sign-in page, where you choose how much it may do. To sign in again later, run codex mcp login {connection} --scopes mcp:read,mcp:write.',
      { connection }
    ),
    cursor: t(
      'mcp.connect.cursor.step',
      'Add this to ~/.cursor/mcp.json; Cursor offers to sign in when the server first connects.'
    ),
    vscode: t(
      'mcp.setup.vscode.connect',
      'Add this to ~/.copilot/mcp-config.json, then choose Authenticate in the actions of the server.'
    ),
    'copilot-cli': t(
      'mcp.setup.copilotCli.connect',
      'Run this in a terminal. Copilot CLI opens the sign-in page when it connects.'
    ),
    gemini: t(
      'mcp.setup.gemini.connect',
      'Add this to ~/.gemini/settings.json. Then start gemini and type /mcp auth {connection} to sign in.',
      { connection }
    ),
    opencode: t(
      'mcp.setup.opencode.connect',
      'Ask an administrator to register OpenCode with the return address below and give you the client id. Put it in the configuration in place of CLIENT_ID, then run the command.'
    ),
    kiro: t(
      'mcp.setup.kiro.connect',
      'Run this in a terminal, or add the address to ~/.kiro/settings/mcp.json. Kiro opens the sign-in page when it connects.'
    ),
    goose: t(
      'mcp.setup.goose.connect',
      'Run goose configure, choose Add Extension, then Remote Extension (Streamable HTTP), and enter the name {connection} and this address. goose opens the sign-in page when it connects.',
      { connection }
    ),
    other: t(
      'mcp.setup.other.connect',
      'Add an MCP server with this address and the transport "streamable HTTP". The application must support the OAuth sign-in of MCP; it finds the sign-in page by itself.'
    ),
  }

  const copyText = t(
    'mcp.setup.copy',
    'Unpack the file, open a terminal in the folder openctem-skills and copy the skills:'
  )
  const pluginText = t(
    'mcp.setup.plugin',
    'Unpack the file to a place where it can stay, open a terminal in the folder openctem-skills and run:'
  )
  const skillsText: Record<ListedId, string> = {
    'claude-code': pluginText,
    'claude-app': t(
      'mcp.setup.claudeApp.skills',
      'Download each skill. Open Customize, Skills, choose Add, then Upload skill.'
    ),
    codex: pluginText,
    cursor: copyText,
    vscode: t(
      'mcp.setup.vscode.skills',
      'Unpack the file to a place where it can stay. Run "Chat: Install Plugin from Source" from the command palette and choose the folder openctem-skills.'
    ),
    'copilot-cli': pluginText,
    gemini: pluginText,
    opencode: copyText,
    kiro: t(
      'mcp.setup.kiro.skills',
      'Unpack the file and copy the folders inside skills to ~/.kiro/skills.'
    ),
    goose: copyText,
    other: t(
      'mcp.setup.other.skills',
      'Unpack the file and copy the folders inside skills to the folder your application reads. Many read ~/.agents/skills:'
    ),
  }

  const byName = BY_NAME[id]
  const byNameText: Partial<Record<ListedId, string>> = {
    vscode: t(
      'mcp.setup.byNameVscode',
      'Run "Chat: Install Plugin from Source" from the command palette and enter this address.'
    ),
  }
  // Applications that read the copied folders have no command to update.
  const copied = ['cursor', 'opencode', 'kiro', 'goose', 'other'].includes(id)
  const removeByHand: Partial<Record<ListedId, string>> = {
    'claude-app': t(
      'mcp.setup.claudeApp.remove',
      'Remove the skills and the connector under Customize.'
    ),
    cursor: t('mcp.setup.removeEntry', 'Take the entry {connection} out of {file}.', {
      connection,
      file: '~/.cursor/mcp.json',
    }),
    vscode: t('mcp.setup.removeEntry', 'Take the entry {connection} out of {file}.', {
      connection,
      file: '~/.copilot/mcp-config.json',
    }),
    opencode: t('mcp.setup.removeEntry', 'Take the entry {connection} out of {file}.', {
      connection,
      file: '~/.config/opencode/opencode.jsonc',
    }),
    kiro: t('mcp.setup.removeEntry', 'Take the entry {connection} out of {file}.', {
      connection,
      file: '~/.kiro/settings/mcp.json',
    }),
    goose: t('mcp.setup.goose.remove', 'Remove the connection with goose configure.'),
  }

  const tried = TRIED_VERSIONS[id]
  let triedText = t(
    'mcp.setup.notTried',
    'These steps follow the documentation of the application. We have not tried them.'
  )
  // Their run added the skills from a folder, not by name.
  const byFolder = ['codex', 'copilot-cli', 'gemini'].includes(id)
  if (elsewhere && byFolder) {
    triedText = t(
      'mcp.setup.triedSignInFile',
      'We ran these steps with version {version}, with the sign-in; adding the skills by name follows the documentation.',
      { version: tried! }
    )
  } else if (id === 'opencode' || elsewhere) {
    triedText = t(
      'mcp.setup.triedSignIn',
      'We ran these steps with version {version}, with the sign-in.',
      { version: tried! }
    )
  } else if (tried && byFolder) {
    triedText = t(
      'mcp.setup.triedFile',
      'We ran these commands with version {version}, without the sign-in; adding the skills by name follows the documentation.',
      { version: tried }
    )
  } else if (tried) {
    triedText = t(
      'mcp.setup.tried',
      'We ran these commands with version {version}, without the sign-in.',
      { version: tried }
    )
  } else if (id === 'goose') {
    triedText = t(
      'mcp.setup.triedGoose',
      'We tried the skills with version {version}. The connection follows the documentation of goose.',
      { version: '1.64.0' }
    )
  } else if (id === 'other') {
    triedText = t(
      'mcp.setup.openFormat',
      'Works with every application that reads the open Agent Skills format and connects to MCP servers over HTTP.'
    )
  }

  const fromFile = (
    <>
      <SkillsDownload skills={id === 'claude-app' ? SKILL_NAMES : undefined} />
      <Text>{skillsText[id]}</Text>
      {code.skills && <SnippetBlock label={commands} code={code.skills} />}
    </>
  )

  return (
    <div className="space-y-6">
      {cannotReach ? (
        <Alert>
          <AlertTriangle className="text-warning" aria-hidden />
          <AlertTitle>
            {t('mcp.internet.title', 'This application cannot reach {address}', {
              address: installation.address,
            })}
          </AlertTitle>
          <AlertDescription>
            {cannotReach === 'internal'
              ? t(
                  'mcp.internet.internalFix',
                  'It calls from the internet, so it works only with an address the internet can reach. Choose an application that runs on your computer.'
                )
              : t(
                  'mcp.internet.portFix',
                  'It calls from the internet, and only on port 443. Choose an application that runs on your computer.'
                )}
          </AlertDescription>
        </Alert>
      ) : (
        <InstallationAddress installation={installation} />
      )}
      <p className="text-muted-foreground text-xs">{triedText}</p>
      {elsewhere && <MachineNotes id={elsewhere} address={installation.address} />}

      <GuidedSteps className="space-y-4">
        {trust && (
          <GuidedStep
            as="li"
            n={1}
            id="mcp-app-trust"
            title={t('mcp.trust.title', "Trust this installation's certificate")}
            {...stepProps(1)}
          >
            <TrustCertificate fingerprints={privateCA} application={id} name={name} />
            <NextButton onClick={() => go(2)} />
          </GuidedStep>
        )}
        {elsewhere && (
          <GuidedStep
            as="li"
            n={1}
            id="mcp-app-machine"
            title={t('mcp.machine.check', 'Check that machine')}
            {...stepProps(1)}
          >
            <CheckMachine id={elsewhere} installation={installation} />
            <NextButton onClick={() => go(2)} />
          </GuidedStep>
        )}
        <GuidedStep
          as="li"
          n={first}
          id="mcp-app-1"
          title={t('mcp.setup.connectTitle', 'Connect and sign in')}
          {...stepProps(first)}
        >
          {id === 'claude-code' && toReconnect?.includes(name) && earlier && (
            <div className="space-y-3 rounded-md border p-4">
              <p className="text-sm font-medium">
                {t('mcp.setup.before.title', 'You connected {name} before', { name })}
              </p>
              <Text>
                {t(
                  'mcp.setup.before.desc',
                  'To let that connection do what you may do, run these before you connect again as below.'
                )}
              </Text>
              <SnippetBlock label={commands} code={earlier} />
            </div>
          )}
          {elsewhere && elsewhere !== 'opencode' && mustSay}
          {elsewhere === 'claude-code' ? (
            <ClaudeSignIn
              endpoint={endpoint}
              deviceUrl={deviceUrl}
              connection={connection}
              codeAllowed={codeAllowed}
            />
          ) : elsewhere === 'codex' ? (
            <PasteSignIn id="codex" endpoint={endpoint} connection={connection} />
          ) : (
            <>
              <Text>
                {elsewhere
                  ? t(
                      'mcp.machine.openCodeConfig',
                      'On that machine, add this to ~/.config/opencode/opencode.jsonc with your client id in place of CLIENT_ID.'
                    )
                  : connectText[id]}
              </Text>
              {mustSay}
              {id === 'opencode' && (
                <SnippetBlock
                  label={t('mcp.own.returnAddress', 'Return address')}
                  code={OPENCODE_RETURN_ADDRESS}
                />
              )}
              {code.config && <SnippetBlock label={config} code={code.config} />}
              {elsewhere ? (
                <ForwardSignIn endpoint={endpoint} connection={connection} />
              ) : (
                code.connect && <SnippetBlock label={commands} code={code.connect} />
              )}
              {!code.connect && !code.config && address}
            </>
          )}
          {!SELF_DESCRIBED.includes(id) && (
            <Folded title={t('mcp.setup.gemini.refused', 'The sign-in is refused')}>
              <RegisteredWay
                endpoint={endpoint}
                name={id === 'other' ? undefined : name}
                geminiConfig={id === 'gemini'}
                connection={connection}
                access={access}
              />
            </Folded>
          )}
          <NextButton onClick={() => go(first + 1)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={first + 1}
          id="mcp-app-2"
          title={t('mcp.setup.skillsTitle', 'Add the skills')}
          stateLabel={t('mcp.setup.recommended', 'recommended')}
          {...stepProps(first + 1)}
        >
          <Text>
            {t(
              'mcp.setup.skillsWhy',
              'Skills show the application how to check assets and CVEs, verify and fix findings and plan your day in {product}, with no rights of their own.'
            )}
          </Text>
          {byName ? (
            <>
              <Text>
                {byNameText[id] ??
                  (copied
                    ? t(
                        'mcp.setup.byNameCopy',
                        'Run this in a terminal to get the skills with git and copy them.'
                      )
                    : t(
                        'mcp.setup.byName',
                        'Run this in a terminal; there is nothing to download.'
                      ))}
              </Text>
              <SnippetBlock
                label={id === 'vscode' ? t('mcp.connect.address', 'Address') : commands}
                code={byName.add}
              />
              <Folded title={t('mcp.setup.offline', 'Without internet access')}>{fromFile}</Folded>
            </>
          ) : (
            fromFile
          )}
          {id === 'other' && (
            <Text>
              {t(
                'mcp.setup.noInstall',
                'Nothing can be installed? The connection offers the same instructions: tell the application to call the tool get_guide first.'
              )}
            </Text>
          )}
          <NextButton onClick={() => go(first + 2)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={first + 2}
          id="mcp-app-3"
          title={t('mcp.steps.check', 'Check')}
          {...stepProps(first + 2)}
        >
          {organization && (
            <Text>
              {t(
                'mcp.connect.askWhich',
                'Ask {client}: “Which organization is {name} connected to?”',
                { client: name, name: connection }
              )}
            </Text>
          )}
          <ConnectionTest
            endpoint={endpoint}
            mcpOff={mcpOff}
            onTrouble={onTrouble}
            onSignInAgain={elsewhere && (() => go(first))}
            onOtherMachine={elsewhere ? undefined : onOtherMachine}
          />
        </GuidedStep>
      </GuidedSteps>

      {organization && (
        <Folded title={t('mcp.connect.several.title', 'Using several organizations at once')}>
          <Text>
            {t(
              'mcp.connect.several.text',
              'The AI sees every connection that is on and can carry text from one organization to another. Turn off those you do not need. In Claude Code, --scope local instead of --scope user gives each folder its own organization.'
            )}
          </Text>
        </Folded>
      )}

      <Folded title={t('mcp.setup.updateRemove', 'Update or remove')}>
        {byName?.update && (
          <SnippetBlock label={t('mcp.setup.updateByName', 'Update')} code={byName.update} />
        )}
        {id === 'vscode' && (
          <Text>
            {t(
              'mcp.setup.vscode.update',
              'Update with "Chat: Update Plugins", and uninstall in the list of plugins.'
            )}
          </Text>
        )}
        <Text>
          {copied
            ? t(
                'mcp.setup.fromFileCopied',
                'Added from the file? Delete the folders whose names start with openctem- where you copied them, and copy the new ones.'
              )
            : id === 'claude-app'
              ? t(
                  'mcp.setup.claudeApp.update',
                  'To update, remove the skill there and upload the new file.'
                )
              : t(
                  'mcp.setup.fromFileUpdate',
                  'Added from the file? Download the skills again, replace the folder openctem-skills, then update.'
                )}
        </Text>
        {copied && (
          <Text>
            {t(
              'mcp.setup.removeCopied',
              'To remove the skills, delete the folders whose names start with openctem-.'
            )}
          </Text>
        )}
        {code.update && (
          <SnippetBlock label={t('mcp.setup.update', 'Then update')} code={code.update} />
        )}
        {code.removeSkills && (
          <SnippetBlock
            label={t('mcp.setup.removeSkills', 'Remove the skills')}
            code={code.removeSkills}
          />
        )}
        {code.removeConnection && (
          <SnippetBlock
            label={t('mcp.setup.removeConnection', 'Remove the connection')}
            code={code.removeConnection}
          />
        )}
        {removeByHand[id] && <Text>{removeByHand[id]}</Text>}
      </Folded>
    </div>
  )
}
