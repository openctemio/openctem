/**
 * The skills are added by name from their public repository; the download is
 * for a computer without internet access. The commands are those of the README
 * of that repository (github.com/openctemio/skills).
 */
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/mcp.json'
import vi_ from '@/lib/i18n/dictionaries/vi/mcp.json'

import { ClientSetup } from '../components/client-setup'
import { OwnWay } from '../components/own-way'
import { BY_NAME, SKILLS_CLONE } from '../lib/client-setup'
import { describeInstallation } from '../lib/installation'

vi.mock('../api/connections', async (original) => ({
  ...(await original<typeof import('../api/connections')>()),
  useOrgClients: () => ({ data: undefined, isLoading: false }),
  useMyReach: () => ({ data: undefined }),
}))

Element.prototype.scrollIntoView ??= () => {}

const REPO = 'openctemio/skills'
const CLONE = `git clone https://github.com/${REPO} openctem-skills`
const copyInto = (dir: string) => [`mkdir -p ${dir}`, `cp -R openctem-skills/skills/. ${dir}/`]
const lines = (...l: string[]) => l.join('\n')
const cloned = (dir: string) => ({
  add: lines(CLONE, ...copyInto(dir)),
  update: lines('git -C openctem-skills pull', ...copyInto(dir)),
})

describe('the commands are those of the public repository', () => {
  it('for every application that has a way by name', () => {
    expect(BY_NAME).toEqual({
      'claude-code': {
        add: lines(
          `claude plugin marketplace add ${REPO}`,
          'claude plugin install openctem@openctem'
        ),
        update: lines(
          'claude plugin marketplace update openctem',
          'claude plugin update openctem@openctem'
        ),
      },
      codex: {
        add: lines(`codex plugin marketplace add ${REPO}`, 'codex plugin add openctem@openctem'),
        update: lines(
          'codex plugin marketplace upgrade openctem',
          'codex plugin add openctem@openctem'
        ),
      },
      'copilot-cli': {
        add: lines(
          `copilot plugin marketplace add ${REPO}`,
          'copilot plugin install openctem@openctem'
        ),
        update: 'copilot plugin update openctem',
      },
      gemini: {
        add: `gemini extensions install https://github.com/${REPO}`,
        update: 'gemini extensions update openctem',
      },
      vscode: { add: `https://github.com/${REPO}` },
      cursor: cloned('~/.agents/skills'),
      opencode: cloned('~/.agents/skills'),
      goose: cloned('~/.agents/skills'),
      other: cloned('~/.agents/skills'),
      kiro: cloned('~/.kiro/skills'),
    })
    expect(SKILLS_CLONE).toBe(CLONE)
    expect(JSON.stringify(BY_NAME)).not.toMatch(/oct_|bearer|authorization|curl|wget|\| ?(ba)?sh/i)
  })
})

const show = () =>
  render(
    <ClientSetup
      installation={describeInstallation(undefined, 'https://ctem.example')}
      access={{
        orgName: 'Example',
        canReadClients: false,
        canRegister: false,
        onRegister: vi.fn(),
      }}
    />
  )
const pick = (name: string) => userEvent.click(screen.getByRole('radio', { name }))
const press = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const block = (text: string) =>
  screen.queryAllByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes(text))[0]
const follows = (first: Element, then: Element) =>
  !!(first.compareDocumentPosition(then) & Node.DOCUMENT_POSITION_FOLLOWING)

describe('the step that adds the skills', () => {
  it('shows the commands by name in one block, the download folded under them', () => {
    show()
    press(/^Add the skills/)
    const add = block(`marketplace add ${REPO}`)
    expect(add).toHaveTextContent('claude plugin install openctem@openctem')
    expect(block('marketplace add ./')).toBeUndefined()
    expect(screen.queryByRole('button', { name: 'Download the skills' })).toBeNull()
    const offline = screen.getByRole('button', { name: 'Without internet access' })
    expect(follows(add, offline)).toBe(true)
    fireEvent.click(offline)
    expect(screen.getByRole('button', { name: 'Download the skills' })).toBeVisible()
    expect(block('marketplace add ./')).toBeVisible()
    expect(screen.getByText(/Unpack the file to a place where it can stay/)).toBeVisible()
  })

  it('gives VS Code the address of the repository', async () => {
    show()
    await pick('VS Code')
    press(/^Add the skills/)
    expect(block(`https://github.com/${REPO}`)).toBeVisible()
    expect(screen.getByText(/Install Plugin from Source.*enter this address/)).toBeVisible()
  })

  it('leaves the Claude app with the download', async () => {
    show()
    await pick('Claude app (web, desktop)')
    press(/^Add the skills/)
    expect(screen.getByRole('button', { name: 'openctem-check-cve' })).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Without internet access' })).toBeNull()
  })

  it('does not say that a command it did not run was tried', async () => {
    show()
    await pick('Codex')
    expect(screen.getByText(/adding the skills by name follows the documentation/)).toBeVisible()
  })
})

describe('update or remove', () => {
  it('updates by name first, then as who added from the file', () => {
    show()
    press(/^Update or remove/)
    const byName = block('claude plugin marketplace update openctem')
    const fromFile = screen.getByText(/^Added from the file\?/)
    expect(follows(byName, fromFile)).toBe(true)
    expect(block('claude plugin uninstall openctem@openctem')).toBeVisible()
  })

  it('pulls and copies again where the folders were copied', async () => {
    show()
    await pick('Cursor')
    press(/^Update or remove/)
    expect(block('git -C openctem-skills pull')).toBeVisible()
    expect(screen.getByText(/^To remove the skills, delete the folders/)).toBeVisible()
  })
})

describe('an AI of one’s own', () => {
  it('gets the folder by name, the download folded under it', () => {
    render(
      <OwnWay
        endpoint="https://ctem.example/api/v1/mcp"
        orgName="Example"
        mcpOff={false}
        canReadClients={false}
        canRegister={false}
        canJoin={false}
        onRegister={vi.fn()}
        onTrouble={vi.fn()}
      />
    )
    press(/Fill in its settings/)
    press(/^Add the skills/)
    expect(block(CLONE)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Download the skills' })).toBeNull()
    press(/^Without internet access/)
    expect(screen.getByRole('button', { name: 'Download the skills' })).toBeVisible()
  })
})

describe('what the skills are said to be', () => {
  it.each([
    ['en', en, /only read/i, /no rights of their own/],
    ['vi', vi_, /chỉ đọc/i, /không cấp thêm quyền/],
  ])('gives no rights and is not called read-only (%s)', (_, words, not, has) => {
    expect(words['mcp.setup.skillsWhy']).not.toMatch(not)
    expect(words['mcp.setup.skillsWhy']).toMatch(has)
  })
})
