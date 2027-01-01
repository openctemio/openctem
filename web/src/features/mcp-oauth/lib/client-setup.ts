/**
 * The commands and settings that connect an AI application to this instance
 * and add the skills to it. The same steps stand in the README of the skills; a test
 * keeps the two equal. Never a key or a token in a command.
 */

import { DEFAULT_NAME } from './connection-name'

export const APPLICATION_IDS = [
  'claude-code',
  'claude-app',
  'codex',
  'cursor',
  'vscode',
  'copilot-cli',
  'gemini',
  'opencode',
  'kiro',
  'goose',
  'other',
  'own',
] as const

export type ApplicationId = (typeof APPLICATION_IDS)[number]

/** Names of the applications (proper names, never translated). */
export const APPLICATION_NAMES: Record<Exclude<ApplicationId, 'other' | 'own'>, string> = {
  'claude-code': 'Claude Code',
  'claude-app': 'Claude (web, desktop)',
  codex: 'Codex',
  cursor: 'Cursor',
  vscode: 'VS Code',
  'copilot-cli': 'Copilot CLI',
  gemini: 'Gemini CLI',
  opencode: 'OpenCode',
  kiro: 'Kiro',
  goose: 'goose',
}

/** Calls this installation from the internet; every other one from the person's computer. */
export const FROM_INTERNET: readonly ApplicationId[] = ['claude-app']

/** Publishes a description of itself, so nobody has to register it. */
export const SELF_DESCRIBED: readonly ApplicationId[] = ['claude-code', 'claude-app', 'vscode']

/**
 * The variable that names a file of further trusted certificates, where the
 * application's documentation gives one (read on 29 December 2026). The others
 * go by the certificates of the operating system.
 */
export const CA_VARIABLES: Partial<Record<ApplicationId, string>> = {
  'claude-code': 'NODE_EXTRA_CA_CERTS',
  codex: 'CODEX_CA_CERTIFICATE',
  gemini: 'NODE_EXTRA_CA_CERTS',
  opencode: 'NODE_EXTRA_CA_CERTS',
}

/** The version whose commands we ran. Missing: read in its documentation only. */
export const TRIED_VERSIONS: Partial<Record<ApplicationId, string>> = {
  'claude-code': '2.1.358',
  codex: '0.180.0',
  'copilot-cli': '1.0.129',
  gemini: '0.74.1',
  opencode: '1.19.6',
}

/** The skills of the package (its manifest.json). */
export const SKILL_NAMES = [
  'openctem-check-assets',
  'openctem-check-cve',
  'openctem-fix-findings',
  'openctem-my-work-today',
  'openctem-setup',
  'openctem-verify-findings',
  'openctem-weekly-report',
  'openctem-write-findings',
] as const

export interface SetupCode {
  /** Adds the server and signs in. */
  connect?: string
  /** Settings to put into a file, where there is no command. */
  config?: string
  /** Adds the skills, run in the unpacked folder. */
  skills?: string
  update?: string
  removeSkills?: string
  removeConnection?: string
  /** Takes only the entry away, to add it with other settings. */
  removeEntry?: string
}

/**
 * What an application asks for when its settings can name it: whatever the
 * person may do. On the sign-in page the person gives that or less. An
 * application whose settings name nothing asks for the advertised scopes: the
 * read scopes and mcp:write.
 */
export const ASKED_SCOPES = ['mcp:read', 'mcp:write'] as const

/** The settings of Claude Code for the endpoint, quoted for a shell. */
export function claudeCodeSettings(url: string, oauth: { callbackPort?: number } = {}): string {
  return `'${JSON.stringify({ type: 'http', url, oauth: { ...oauth, scopes: ASKED_SCOPES.join(' ') } })}'`
}

/**
 * Where OpenCode waits for the end of the sign-in. It signs in only with an id
 * that the organization registered with this address.
 */
export const OPENCODE_RETURN_ADDRESS = 'http://127.0.0.1:19876/mcp/oauth/callback'

const COPY_SKILLS = ['mkdir -p ~/.agents/skills', 'cp -R skills/. ~/.agents/skills/'].join('\n')

/**
 * The code of every application for the MCP endpoint at url; clientId is the
 * one registered for OpenCode, name what the application calls the connection
 * (connection-name.ts). The package of skills stays openctem.
 */
export function buildSetup(
  url: string,
  clientId = 'CLIENT_ID',
  name = DEFAULT_NAME
): Record<ApplicationId, SetupCode> {
  const removeFromClaude = `claude mcp remove --scope user ${name}`
  const lines = (...l: string[]) => l.join('\n')
  const json = (v: unknown) => JSON.stringify(v, null, 2)
  return {
    'claude-code': {
      connect: lines(
        `claude mcp add-json --scope user ${name} ${claudeCodeSettings(url)}`,
        `claude mcp login ${name}`
      ),
      skills: lines('claude plugin marketplace add ./', 'claude plugin install openctem@openctem'),
      update: 'claude plugin update openctem@openctem',
      removeSkills: lines(
        'claude plugin uninstall openctem@openctem',
        'claude plugin marketplace remove openctem'
      ),
      removeConnection: lines(`claude mcp logout ${name}`, removeFromClaude),
      removeEntry: removeFromClaude,
    },
    'claude-app': {},
    codex: {
      connect: `codex mcp add ${name} --url ${url}`,
      skills: lines('codex plugin marketplace add ./', 'codex plugin add openctem@openctem'),
      update: 'codex plugin add openctem@openctem',
      removeSkills: lines(
        'codex plugin remove openctem@openctem',
        'codex plugin marketplace remove openctem'
      ),
      removeConnection: `codex mcp remove ${name}`,
    },
    cursor: {
      config: json({ mcpServers: { [name]: { url } } }),
      skills: COPY_SKILLS,
    },
    vscode: {
      config: json({ mcpServers: { [name]: { type: 'http', url, tools: ['*'] } } }),
      update: '/plugin update openctem',
      removeSkills: '/plugin uninstall openctem',
    },
    'copilot-cli': {
      connect: `copilot mcp add --transport http ${name} ${url}`,
      skills: lines(
        'copilot plugin marketplace add ./',
        'copilot plugin install openctem@openctem'
      ),
      removeSkills: lines(
        'copilot plugin uninstall openctem@openctem',
        'copilot plugin marketplace remove openctem'
      ),
      removeConnection: `copilot mcp remove ${name}`,
    },
    gemini: {
      // Its command cannot name what to ask for.
      config: json({
        mcpServers: { [name]: { httpUrl: url, oauth: { enabled: true, scopes: ASKED_SCOPES } } },
      }),
      skills: 'gemini extensions install .',
      update: 'gemini extensions update openctem',
      removeSkills: 'gemini extensions uninstall openctem',
      removeConnection: `gemini mcp remove --scope user ${name}`,
    },
    opencode: {
      config: json({
        mcp: { [name]: { type: 'remote', url, oauth: { clientId } } },
      }),
      connect: `opencode mcp auth ${name}`,
      skills: COPY_SKILLS,
      removeConnection: `opencode mcp logout ${name}`,
    },
    kiro: { connect: `kiro-cli mcp add --name ${name} --url ${url}` },
    goose: { skills: COPY_SKILLS },
    other: { skills: COPY_SKILLS },
    own: {},
  }
}

/** The public repository of the skills; it needs no account. */
export const SKILLS_REPOSITORY = 'https://github.com/openctemio/skills'
export const SKILLS_CLONE = `git clone ${SKILLS_REPOSITORY} openctem-skills`

const copyCloned = (folder: string) =>
  [`mkdir -p ${folder}`, `cp -R openctem-skills/skills/. ${folder}/`].join('\n')
const cloned = (folder: string) => ({
  add: `${SKILLS_CLONE}\n${copyCloned(folder)}`,
  update: `git -C openctem-skills pull\n${copyCloned(folder)}`,
})

/**
 * Adding the skills straight from that repository, as its README gives it for
 * each application. Those without an entry add them from the downloaded file.
 */
export const BY_NAME: Partial<Record<ApplicationId, { add: string; update?: string }>> = {
  'claude-code': {
    add: 'claude plugin marketplace add openctemio/skills\nclaude plugin install openctem@openctem',
    update: 'claude plugin marketplace update openctem\nclaude plugin update openctem@openctem',
  },
  codex: {
    add: 'codex plugin marketplace add openctemio/skills\ncodex plugin add openctem@openctem',
    update: 'codex plugin marketplace upgrade openctem\ncodex plugin add openctem@openctem',
  },
  'copilot-cli': {
    add: 'copilot plugin marketplace add openctemio/skills\ncopilot plugin install openctem@openctem',
    update: 'copilot plugin update openctem',
  },
  gemini: {
    add: `gemini extensions install ${SKILLS_REPOSITORY}`,
    update: 'gemini extensions update openctem',
  },
  // The address to enter for "Chat: Install Plugin from Source".
  vscode: { add: SKILLS_REPOSITORY },
  cursor: cloned('~/.agents/skills'),
  opencode: cloned('~/.agents/skills'),
  goose: cloned('~/.agents/skills'),
  other: cloned('~/.agents/skills'),
  kiro: cloned('~/.kiro/skills'),
}
