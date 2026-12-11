import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'
import { McpOffNotice } from '../mcp-off-notice'

const wrap = (ui: React.ReactNode) => render(<I18nProvider locale="en">{ui}</I18nProvider>)

describe('McpOffNotice', () => {
  it('tells the owner how to turn MCP on, and opens Policy', async () => {
    const open = vi.fn()
    wrap(<McpOffNotice canTurnOn onOpenPolicy={open} />)
    expect(screen.getByText('MCP is turned off for this organization')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Turn on in Policy' }))
    expect(open).toHaveBeenCalled()
  })

  it('tells anyone else to ask an owner, with no button', () => {
    wrap(<McpOffNotice canTurnOn={false} onOpenPolicy={vi.fn()} />)
    expect(screen.getByText(/Ask an owner/)).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
  })
})
