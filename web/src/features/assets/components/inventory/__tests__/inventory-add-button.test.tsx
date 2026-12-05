/**
 * "Add asset" uses the shared action menu: the anchored menu on a wide
 * screen, the bottom sheet on a phone (owner rule: action menus are a bottom
 * sheet on a phone).
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'
import type { AssetTypeRegistry } from '@/features/asset-types/lib/asset-registry'
import { InventoryAddButton } from '../inventory-add-button'

const registry = {
  lenses: [
    { id: 'infrastructure', label: 'Infrastructure' },
    { id: 'applications', label: 'Applications' },
  ],
  types: ['host', 'server', 'network', 'website', 'api', 'repository', 'mobile'].map((t, i) => ({
    type: t,
    label: t[0].toUpperCase() + t.slice(1),
    lens: i < 3 ? 'infrastructure' : 'applications',
  })),
} as unknown as AssetTypeRegistry

const desktopWidth = window.innerWidth
function setWidth(w: number) {
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: w })
}

function renderButton() {
  return render(
    <I18nProvider locale="en">
      <InventoryAddButton registry={registry} view={null} onAdd={vi.fn()} compact />
    </I18nProvider>
  )
}

describe('InventoryAddButton', () => {
  afterEach(() => setWidth(desktopWidth))

  it('opens a bottom sheet on a phone, not a dropdown', async () => {
    setWidth(390)
    renderButton()
    await waitFor(() => expect(document.querySelector('[data-action-menu-pending]')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Add asset' }))
    const sheet = await screen.findByRole('dialog', { name: 'Add asset' })
    expect(within(sheet).getByRole('button', { name: 'Website' })).toBeInTheDocument()
    expect(screen.queryByRole('menu')).toBeNull()
  })

  it('opens the anchored menu on a wide screen', async () => {
    setWidth(1280)
    renderButton()
    await waitFor(() => expect(document.querySelector('[data-action-menu-pending]')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Add asset' }))
    expect(await screen.findByRole('menu')).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Website' })).toBeInTheDocument()
  })
})
