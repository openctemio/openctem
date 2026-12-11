import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

const toggle = vi.fn()
vi.mock('../../api/use-nav-pins', () => ({
  useNavPins: () => ({ isPinned: () => false, toggle }),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback: string, vars?: Record<string, string>) =>
      fallback.replace('{name}', vars?.name ?? ''),
  }),
}))
vi.mock('@/components/ui/sidebar', () => ({
  SidebarMenuAction: (props: React.ComponentProps<'button'>) => <button {...props} />,
}))

import { PinAction } from '../pin-action'

describe('PinAction', () => {
  it('is out of the Tab order, and P on the row pins it', () => {
    render(
      <ul>
        <li>
          <button type="button" role="link" aria-label="Findings">
            Findings
          </button>
          <PinAction pin={{ kind: 'nav', ref: 'findings' } as never} label="Findings" />
        </li>
      </ul>
    )
    expect(screen.getByRole('button', { name: /Pin Findings/ })).toHaveAttribute('tabindex', '-1')
    fireEvent.keyDown(screen.getByRole('link', { name: 'Findings' }), { key: 'p' })
    expect(toggle).toHaveBeenCalledTimes(1)
    // A chord (Ctrl+P is print) is not a pin.
    fireEvent.keyDown(screen.getByRole('link', { name: 'Findings' }), { key: 'p', ctrlKey: true })
    expect(toggle).toHaveBeenCalledTimes(1)
  })
})
