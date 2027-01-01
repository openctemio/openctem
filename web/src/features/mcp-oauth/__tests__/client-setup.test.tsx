import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api/connections', () => ({
  useOrgClients: () => ({ data: undefined, isLoading: false }),
  fetchMyConnections: vi.fn(async () => ({ data: [] })),
}))

import { ClientSetup } from '../components/client-setup'
import { describeInstallation } from '../lib/installation'
import {
  APPLICATION_IDS,
  APPLICATION_NAMES,
  BY_NAME,
  buildSetup,
  OPENCODE_RETURN_ADDRESS,
  SKILL_NAMES,
  TRIED_VERSIONS,
  type ApplicationId,
} from '../lib/client-setup'
import en from '@/lib/i18n/dictionaries/en/mcp.json'
import vi_ from '@/lib/i18n/dictionaries/vi/mcp.json'
import { buildSnippets } from '../lib/client-snippets'
import { forwardedSignIn } from '../lib/other-machine'

Element.prototype.scrollIntoView ??= () => {}

const URL_HERE = 'https://ctem.example/api/v1/mcp'
const skillsDir = path.resolve(process.cwd(), '../server/internal/app/skillpack/files')
const readme = readFileSync(path.join(skillsDir, 'README.md'), 'utf8').replaceAll(
  'https://openctem.example.com/api/v1/mcp',
  URL_HERE
)
const headings: Record<ApplicationId, string> = {
  'claude-code': 'Claude Code',
  'claude-app': 'Claude on the web and desktop',
  codex: 'Codex',
  cursor: 'Cursor',
  vscode: 'VS Code and Copilot CLI',
  'copilot-cli': 'VS Code and Copilot CLI',
  gemini: 'Gemini CLI',
  opencode: 'OpenCode',
  kiro: 'Kiro',
  goose: 'goose',
  other: 'Another application that reads the open format',
  own: 'Your own AI agent',
}
const section = (title: string) => {
  const found = readme.split(/^#{2,3} /m).find((s) => s.startsWith(`${title}\n`))
  if (!found) throw new Error(`the README of the skills has no section ${title}`)
  return found
}
// The README comes from the repository of the skills, and still has the OpenCode
// command that no server accepts. Compared again as soon as a copy with the
// registered client id is taken over.
const OLD_OPENCODE_LINE = `opencode mcp add openctem --url ${URL_HERE}`
const oldOpenCode = section('OpenCode').includes(OLD_OPENCODE_LINE)

function show(toReconnect?: string[]) {
  return render(
    <ClientSetup
      toReconnect={toReconnect}
      installation={describeInstallation(undefined, 'https://ctem.example')}
      access={{
        orgName: 'Example',
        canReadClients: false,
        canRegister: false,
        onRegister: vi.fn(),
      }}
    />
  )
}

async function pick(name: string) {
  await userEvent.click(screen.getByRole('radio', { name }))
}

const openSkills = () => fireEvent.click(screen.getByRole('button', { name: /^Add the skills/ }))

describe('the steps are those of the README of the skills', () => {
  const compared = APPLICATION_IDS.filter((id) => id !== 'opencode' || !oldOpenCode)
  it.each(compared)('%s', (id) => {
    const text = section(headings[id]) + section('Copy the skills')
    const { config, ...commands } = buildSetup(URL_HERE)[id]
    for (const line of Object.values(commands).flatMap((c) => c.split('\n'))) {
      expect(text).toContain(line)
    }
    if (config) expect(text.replace(/\s/g, '')).toContain(config.replace(/\s/g, ''))
  })

  // Those that add the folder as a plugin have a command by name.
  it.each(['claude-code', 'codex', 'copilot-cli'] as const)('%s by name', (id) => {
    const { add, update } = BY_NAME[id]!
    for (const line of `${add}\n${update}`.split('\n')) {
      expect(section(headings[id])).toContain(line)
    }
  })

  it('shows every command block of the README', () => {
    // The page shows both: by name, and folded under it from the file.
    const shown = new Set(
      [...Object.values(buildSetup(URL_HERE)), ...Object.values(BY_NAME)].flatMap((c) =>
        Object.values(c).flatMap((s: string) => s.split('\n'))
      )
    )
    const blocks = [...readme.matchAll(/```sh\n([\s\S]*?)```/g)].flatMap((m) =>
      m[1].trim().split('\n')
    )
    expect(blocks.length).toBeGreaterThan(10)
    expect(blocks.filter((l) => !shown.has(l))).toEqual(oldOpenCode ? [OLD_OPENCODE_LINE] : [])
  })

  it('calls the same versions tried', () => {
    for (const [id, version] of Object.entries(TRIED_VERSIONS)) {
      const name = APPLICATION_NAMES[id as keyof typeof APPLICATION_NAMES]
      expect(readme).toMatch(new RegExp(`^\\|.*${name}.*${version.replaceAll('.', '\\.')}`, 'm'))
    }
  })

  it('names the skills of the package', () => {
    const manifest = JSON.parse(readFileSync(path.join(skillsDir, 'manifest.json'), 'utf8'))
    expect(manifest.skills.map((s: { name: string }) => s.name).sort()).toEqual([...SKILL_NAMES])
  })
})

describe('Claude Code asks for whatever its person may do', () => {
  const oauthOf = (commands: string) => {
    const [, settings] = commands.match(/add-json .*?openctem '([^']+)'/) ?? []
    return JSON.parse(settings ?? '{}')
  }

  it('names the scopes, because it asks only for what is named or advertised', () => {
    const { connect } = buildSetup(URL_HERE)['claude-code']
    expect(oauthOf(connect!)).toEqual({
      type: 'http',
      url: URL_HERE,
      oauth: { scopes: 'mcp:read mcp:write' },
    })
  })

  it('does so too through an SSH connection, with the fixed port', () => {
    expect(oauthOf(forwardedSignIn(URL_HERE))).toEqual({
      type: 'http',
      url: URL_HERE,
      oauth: { callbackPort: 33418, scopes: 'mcp:read mcp:write' },
    })
  })

  it('says that the person allows it or not on the sign-in page', () => {
    show()
    expect(
      screen.getByText(/it shows what the application may do, and you allow it or not/)
    ).toBeInTheDocument()
  })
})

describe('OpenCode signs in with an id that an administrator registered', () => {
  it('puts the id into its settings before it signs in', () => {
    const { config, connect } = buildSetup(URL_HERE).opencode
    expect(JSON.parse(config!)).toEqual({
      mcp: { openctem: { type: 'remote', url: URL_HERE, oauth: { clientId: 'CLIENT_ID' } } },
    })
    // "mcp add" writes an entry without the id, and its sign-in is refused.
    expect(connect).toBe('opencode mcp auth openctem')
  })

  it('says who registers it, and with which address', async () => {
    show()
    await pick('OpenCode')
    expect(screen.getByText(/Ask an administrator to register OpenCode/)).toBeInTheDocument()
    expect(screen.getByText(OPENCODE_RETURN_ADDRESS)).toBeInTheDocument()
    expect(screen.getByText(/with version 1\.19\.6, with the sign-in/)).toBeInTheDocument()
    const [settings, command] = ['"clientId"', 'opencode mcp auth'].map((s) =>
      screen.getByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes(s))
    )
    expect(
      settings.compareDocumentPosition(command) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy()
  })

  it.skipIf(oldOpenCode)('gives the same address in the README', () => {
    expect(section('OpenCode')).toContain(OPENCODE_RETURN_ADDRESS)
  })
})

describe('the others ask for the same where their settings can name it', () => {
  it('Gemini CLI names it in its settings file; its command cannot', () => {
    const { config, connect } = buildSetup(URL_HERE).gemini
    expect(connect).toBeUndefined()
    expect(JSON.parse(config!)).toEqual({
      mcpServers: {
        openctem: {
          httpUrl: URL_HERE,
          oauth: { enabled: true, scopes: ['mcp:read', 'mcp:write'] },
        },
      },
    })
    expect(
      JSON.parse(buildSnippets(URL_HERE, 'octc_1').geminiJson).mcpServers.openctem.oauth
    ).toEqual(
      expect.objectContaining({
        clientId: 'octc_1',
        scopes: ['mcp:read', 'mcp:write'],
      })
    )
  })

  it.each([
    ['en', en],
    ['vi', vi_],
  ])('Codex signs in again with it (%s)', (_, words) => {
    expect(words['mcp.setup.codex.connect']).toContain(
      'codex mcp login {connection} --scopes mcp:read,mcp:write'
    )
  })

  it.each([
    ['en', en],
    ['vi', vi_],
  ])('no step says that an application only reads: the sign-in page asks (%s)', (_, words) => {
    const steps = Object.entries(words).filter(([key]) =>
      /^mcp\.(setup\.\w+\.connect|machine\.(openCodeConfig|bridgeNeeds)|signIn\.codeWhen)$/.test(
        key
      )
    )
    expect(steps.length).toBeGreaterThan(8)
    for (const [key, text] of steps)
      expect(text, key).not.toMatch(/only reads?|reading only|chỉ (để )?đọc|chỉ xin quyền đọc/i)
  })
})

describe('an application that was connected before', () => {
  const TITLE = 'You connected Claude Code before'

  it('is removed first, then connected again', () => {
    show(['Claude Code'])
    expect(screen.getByText(TITLE)).toBeVisible()
    const [remove, connect] = ['claude mcp remove', 'claude mcp add-json'].map(
      (c) =>
        screen.getAllByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes(c))[0]
    )
    expect(remove).toHaveTextContent('claude mcp logout openctem')
    expect(remove.compareDocumentPosition(connect) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('says nothing to a person without one, nor for another application', async () => {
    const { unmount } = show()
    expect(screen.queryByText(TITLE)).toBeNull()
    unmount()
    show(['Desk Assistant'])
    expect(screen.queryByText(/before$/)).toBeNull()
    await pick('Codex')
    expect(screen.queryByText(/^You connected/)).toBeNull()
  })
})

describe('ClientSetup', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('never shows a key and never pipes a download into a shell', () => {
    const all = JSON.stringify(buildSetup(URL_HERE))
    expect(all).not.toMatch(/oct_|bearer|authorization|curl|wget|\| ?(ba)?sh/i)
  })

  it('shows only the steps of the picked application, with this address', async () => {
    show()
    openSkills()
    expect(screen.getByText(/claude plugin install openctem@openctem/)).toBeInTheDocument()
    await pick('Codex')
    expect(
      screen.getByText(new RegExp(`codex mcp add openctem --url ${URL_HERE}`))
    ).toBeInTheDocument()
    openSkills()
    expect(screen.queryByText(/claude plugin/)).not.toBeInTheDocument()
    // Adding the server opens the sign-in page already: a login command after
    // it would ask a second time and leave two connections.
    expect(buildSetup(URL_HERE).codex.connect).not.toContain('login')
  })

  it('says what was tried and what was not', async () => {
    show()
    expect(screen.getByText(/with version 2\.1\.358, without the sign-in/)).toBeInTheDocument()
    await pick('Kiro')
    expect(screen.getByText(/We have not tried them/)).toBeInTheDocument()
  })

  it('has complete steps for an application we do not know', async () => {
    show()
    await pick('Another application')
    expect(screen.getByText(URL_HERE)).toBeInTheDocument()
    openSkills()
    fireEvent.click(screen.getByRole('button', { name: 'Without internet access' }))
    expect(screen.getByText(/cp -R skills/)).toBeInTheDocument()
    expect(screen.getByText(/get_guide/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Download the skills' })).toBeInTheDocument()
  })

  it('downloads one file for each skill where the application wants that', async () => {
    const fetchFn = vi.fn().mockResolvedValue(new Response('zip', { status: 200 }))
    vi.stubGlobal('fetch', fetchFn)
    const create = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:x')
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockReturnValue()
    show()
    await pick('Claude app (web, desktop)')
    openSkills()
    fireEvent.click(screen.getByRole('button', { name: 'openctem-check-cve' }))
    await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:x'))
    expect(String(fetchFn.mock.calls[0][0])).toContain(
      '/api/v1/mcp-access/skills?skill=openctem-check-cve'
    )
    create.mockRestore()
    revoke.mockRestore()
  })
  it('shows only the pressed download as busy, and holds the other one', async () => {
    let finish = (_: Response) => {}
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise<Response>((resolve) => (finish = resolve)))
    )
    show()
    await pick('Claude app (web, desktop)')
    openSkills()
    const pressed = screen.getByRole('button', { name: 'openctem-check-cve' })
    const other = screen.getByRole('button', { name: 'openctem-my-work-today' })
    fireEvent.click(pressed)
    await waitFor(() => expect(pressed.querySelector('.animate-spin')).not.toBeNull())
    expect(other.querySelector('.animate-spin')).toBeNull()
    expect(other).toBeDisabled()
    finish(new Response('', { status: 500 }))
    await waitFor(() => expect(other).toBeEnabled())
    expect(pressed.querySelector('.animate-spin')).toBeNull()
  })
})
