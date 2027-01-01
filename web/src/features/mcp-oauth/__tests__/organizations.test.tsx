import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const switchTeam = vi.fn(async () => {})
const ORGS = [
  { id: '11111111-aaaa', name: 'Example Org', slug: 'example-org' },
  { id: '22222222-bbbb', name: 'Second Example', slug: 'second-example' },
]
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: ORGS[0], tenants: ORGS, switchTeam, isSwitching: false }),
}))
vi.mock('../api/connections', () => ({
  useOrgClients: () => ({ data: undefined, isLoading: false }),
  fetchMyConnections: vi.fn(async () => ({ data: [] })),
}))

import { ClientSetup } from '../components/client-setup'
import { describeInstallation } from '../lib/installation'
import { buildSetup } from '../lib/client-setup'
import { serverNameFor } from '../lib/server-name'

Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false

const TITLE = 'Which organization do you connect?'
const show = (serverName?: string) =>
  render(
    <ClientSetup
      serverName={serverName}
      installation={describeInstallation(undefined, 'https://ctem.example')}
      access={{
        orgName: 'Example Org',
        canReadClients: false,
        canRegister: false,
        onRegister: vi.fn(),
      }}
    />
  )
const code = () =>
  screen
    .getAllByRole('region')
    .map((r) => r.textContent)
    .join('\n')

describe('the name of a connection', () => {
  it('is the plain one for a person in one organization', () => {
    expect(serverNameFor(ORGS[0], [ORGS[0]])).toBeUndefined()
    expect(serverNameFor(ORGS[0], undefined)).toBeUndefined()
    expect(serverNameFor(null, ORGS)).toBeUndefined()
  })

  it('carries the organization for a person in several', () => {
    expect(ORGS.map((o) => serverNameFor(o, ORGS))).toEqual([
      'openctem-example-org',
      'openctem-second-example',
    ])
  })

  it('stays short, and different for two long names that begin alike', () => {
    const slug = 'a-very-long-organization-name'
    const long = [
      { id: '33333333-cccc', slug: `${slug}-north` },
      { id: '44444444-dddd', slug: `${slug}-south` },
    ]
    const names = long.map((o) => serverNameFor(o, long)!)
    expect(new Set(names).size).toBe(2)
    for (const n of names) expect(n).toMatch(/^openctem-[a-z0-9-]{1,23}$/)
  })

  it('stands in every command of every application', () => {
    const all = buildSetup('https://ctem.example/api/v1/mcp', undefined, 'openctem-second-example')
    for (const c of Object.values(all)) {
      const own = [c.connect, c.config, c.removeConnection, c.removeEntry]
        .filter(Boolean)
        .join('\n')
      expect(own).not.toMatch(/openctem(?!-second-example)/)
    }
  })
})

describe('the step for several organizations', () => {
  beforeEach(() => {
    switchTeam.mockClear()
    window.history.replaceState(null, '', '/settings/mcp')
  })

  it('is not shown to a person in one', () => {
    show()
    expect(screen.queryByText(TITLE)).toBeNull()
    expect(code()).toContain('--scope user openctem ')
  })

  it('stands open above the steps, with the name in the commands', async () => {
    show('openctem-example-org')
    expect(screen.getByRole('combobox', { name: TITLE })).toHaveTextContent('Example Org')
    expect(screen.getByText(/openctem-example-org; choose this organization/)).toBeVisible()
    expect(screen.getByText('This also switches your other open tabs.')).toBeVisible()
    expect(code()).toContain('claude mcp add-json --scope user openctem-example-org ')
    expect(code()).toContain('claude mcp login openctem-example-org')
    await userEvent.click(screen.getByRole('radio', { name: 'Another machine' }))
    await userEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(code()).toContain('claude mcp login openctem-example-org --no-browser')
  })

  it('changes the organization of the page and stays on it', async () => {
    show('openctem-example-org')
    await userEvent.click(screen.getByRole('combobox', { name: TITLE }))
    await userEvent.click(await screen.findByRole('option', { name: 'Second Example' }))
    expect(switchTeam).toHaveBeenCalledWith(ORGS[1].id, { keepLocation: true })
  })
})
