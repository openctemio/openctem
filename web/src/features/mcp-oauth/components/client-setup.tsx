'use client'

import { useState } from 'react'
import { Download, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { GuidedStep, GuidedSteps, useOpenStep } from '@/features/shared/components/guided-step'

import { downloadSkills } from '../api/download-skills'
import {
  APPLICATION_IDS,
  APPLICATION_NAMES,
  buildSetup,
  OPENCODE_RETURN_ADDRESS,
  SKILL_NAMES,
  TRIED_VERSIONS,
  type ApplicationId,
} from '../lib/client-setup'
import { buildSnippets } from '../lib/client-snippets'
import { ConnectionTest } from './connection-test'
import { RemoteSetup } from './remote-setup'
import { Folded, NextButton, Text } from './setup-parts'
import { SnippetBlock } from './snippet-block'
import type { TroubleId } from './trouble-list'

interface ClientSetupProps {
  /** The MCP endpoint of this instance (https://host/api/v1/mcp). */
  endpoint: string
  /** The page where a terminal's code is entered (https://host/oauth/device). */
  deviceUrl: string
  mcpOff?: boolean
  onTrouble?: (id: TroubleId) => void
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
 * The person picks an application and sees only its steps: connect, add the
 * skills, check, and folded below them update and remove.
 */
export function ClientSetup({ endpoint, deviceUrl, mcpOff = false, onTrouble }: ClientSetupProps) {
  const { t } = useTranslation()
  const [id, setId] = useState<ListedId>('claude-code')
  // Any connection may be another application's: no tick is drawn here.
  const { stepProps, go } = useOpenStep([false, false, false])
  const code = buildSetup(endpoint)[id]
  const commands = t('mcp.connect.commands', 'Commands')
  const config = t('mcp.connect.configuration', 'Configuration')
  const address = <SnippetBlock label={t('mcp.connect.address', 'Address')} code={endpoint} />

  const nameOf = (a: ListedId) => {
    if (a === 'other') return t('mcp.setup.other', 'Another application')
    return APPLICATION_NAMES[a]
  }

  const connectText: Record<ListedId, string> = {
    'claude-code': t(
      'mcp.connect.claudeCode.step',
      'Run these on the computer where your browser is, in bash, zsh or PowerShell 7.3 or later. The second command opens the sign-in page: it shows what the application may do, and you allow it or not.'
    ),
    'claude-app': t(
      'mcp.setup.claudeApp.connect',
      'Open Customize, Connectors, choose Add custom connector and paste this address. Then choose Connect. Claude calls the address from the internet, so it must be reachable from there.'
    ),
    codex: t(
      'mcp.setup.codex.connect',
      'Run this in a terminal. Codex opens the sign-in page, for reading only. To let it comment and report fixes too, or to sign in again later, run codex mcp login openctem --scopes mcp:read,mcp:work.'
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
      'Run this in a terminal. Then start gemini and type /mcp auth openctem to sign in.'
    ),
    opencode: t(
      'mcp.setup.opencode.connect',
      'First ask an administrator to register OpenCode under Settings, Outside AI apps (MCP), Applications, with the return address below, and to give you the client id. Add the configuration to ~/.config/opencode/opencode.jsonc with that id in place of CLIENT_ID. Then run the command in a terminal; it opens the sign-in page. OpenCode can only read.'
    ),
    kiro: t(
      'mcp.setup.kiro.connect',
      'Run this in a terminal, or add the address to ~/.kiro/settings/mcp.json. Kiro opens the sign-in page when it connects.'
    ),
    goose: t(
      'mcp.setup.goose.connect',
      'Run goose configure, choose Add Extension, then Remote Extension (Streamable HTTP), and enter the name openctem and this address. goose opens the sign-in page when it connects.'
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

  // Applications that read the copied folders have no command to update.
  const copied = ['cursor', 'opencode', 'kiro', 'goose', 'other'].includes(id)
  const removeByHand: Partial<Record<ListedId, string>> = {
    'claude-app': t(
      'mcp.setup.claudeApp.remove',
      'Remove the skills and the connector under Customize.'
    ),
    cursor: t('mcp.setup.removeEntry', 'Take the entry openctem out of {file}.', {
      file: '~/.cursor/mcp.json',
    }),
    vscode: t('mcp.setup.removeEntry', 'Take the entry openctem out of {file}.', {
      file: '~/.copilot/mcp-config.json',
    }),
    opencode: t('mcp.setup.removeEntry', 'Take the entry openctem out of {file}.', {
      file: '~/.config/opencode/opencode.jsonc',
    }),
    kiro: t('mcp.setup.removeEntry', 'Take the entry openctem out of {file}.', {
      file: '~/.kiro/settings/mcp.json',
    }),
    goose: t('mcp.setup.goose.remove', 'Remove the connection with goose configure.'),
  }

  const tried = TRIED_VERSIONS[id]
  let triedText = t(
    'mcp.setup.notTried',
    'These steps follow the documentation of the application. We have not tried them.'
  )
  if (id === 'opencode') {
    triedText = t(
      'mcp.setup.triedSignIn',
      'We ran these steps with version {version}, with the sign-in.',
      { version: TRIED_VERSIONS.opencode! }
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

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Label htmlFor="mcp-application">
          {t('mcp.setup.application', 'Which application do you use?')}
        </Label>
        <Select value={id} onValueChange={(v) => setId(v as ListedId)}>
          <SelectTrigger id="mcp-application" className="w-full sm:w-72">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {LISTED.map((a) => (
              <SelectItem key={a} value={a}>
                {nameOf(a)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-muted-foreground text-xs">{triedText}</p>
      </div>

      <GuidedSteps className="space-y-4">
        <GuidedStep
          as="li"
          n={1}
          id="mcp-app-1"
          title={t('mcp.setup.connectTitle', 'Connect and sign in')}
          {...stepProps(1)}
        >
          <Text>{connectText[id]}</Text>
          {id === 'opencode' && (
            <SnippetBlock
              label={t('mcp.own.returnAddress', 'Return address')}
              code={OPENCODE_RETURN_ADDRESS}
            />
          )}
          {code.config && <SnippetBlock label={config} code={code.config} />}
          {code.connect && <SnippetBlock label={commands} code={code.connect} />}
          {!code.connect && !code.config && address}
          {id === 'gemini' && (
            <Folded title={t('mcp.setup.gemini.refused', 'The sign-in is refused')}>
              <Text>
                {t(
                  'mcp.connect.gemini.step',
                  'Gemini CLI needs an application id: ask an administrator to register one under Settings, Outside AI apps (MCP), Applications, with the address shown in redirectUri. Put the id in clientId, add this to ~/.gemini/settings.json, then run /mcp auth openctem.'
                )}
              </Text>
              <SnippetBlock label={config} code={buildSnippets(endpoint).geminiJson} />
            </Folded>
          )}
          <NextButton onClick={() => go(2)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={2}
          id="mcp-app-2"
          title={t('mcp.setup.skillsTitle', 'Add the skills')}
          stateLabel={t('mcp.setup.recommended', 'recommended')}
          {...stepProps(2)}
        >
          <Text>
            {t(
              'mcp.setup.skillsWhy',
              'Skills are short instructions that show the application how to work with {product}: what needs you today, and whether a CVE was found. They only read and give no extra rights.'
            )}
          </Text>
          <SkillsDownload skills={id === 'claude-app' ? SKILL_NAMES : undefined} />
          <Text>{skillsText[id]}</Text>
          {code.skills && <SnippetBlock label={commands} code={code.skills} />}
          {id === 'other' && (
            <Text>
              {t(
                'mcp.setup.noInstall',
                'Nothing can be installed? The connection offers the same instructions: tell the application to call the tool get_guide first.'
              )}
            </Text>
          )}
          <NextButton onClick={() => go(3)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={3}
          id="mcp-app-3"
          title={t('mcp.steps.check', 'Check')}
          {...stepProps(3)}
        >
          <ConnectionTest mcpOff={mcpOff} onTrouble={onTrouble} />
        </GuidedStep>
      </GuidedSteps>

      <Folded title={t('mcp.setup.updateRemove', 'Update or remove')}>
        <Text>
          {copied
            ? t(
                'mcp.setup.updateCopied',
                'To update, delete the folders whose names start with openctem- where you copied them, and copy the new ones. To remove the skills, only delete them.'
              )
            : id === 'claude-app'
              ? t(
                  'mcp.setup.claudeApp.update',
                  'To update, remove the skill there and upload the new file.'
                )
              : t(
                  'mcp.setup.updatePlugin',
                  'To update, download the skills again and replace the folder openctem-skills with the new one.'
                )}
        </Text>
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

      <Folded title={t('mcp.setup.remote', 'The application runs on another machine')}>
        <RemoteSetup endpoint={endpoint} deviceUrl={deviceUrl} />
      </Folded>
    </div>
  )
}
