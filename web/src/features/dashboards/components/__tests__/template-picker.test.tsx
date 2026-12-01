import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { TemplatePicker, type TemplateChoice } from '../template-picker'
import { DASHBOARD_TEMPLATES } from '../../templates'

const catalog = vi.hoisted(() => ({ ids: undefined as string[] | undefined }))
vi.mock('@/features/dashboards/api/widget-spec', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/dashboards/api/widget-spec')>()),
  useWidgetCatalog: () => ({
    data: catalog.ids ? { metrics: catalog.ids.map((id) => ({ id })) } : undefined,
  }),
}))

const allMetrics = () => [
  ...new Set(
    DASHBOARD_TEMPLATES.flatMap((t) =>
      t.widgets.map((w) => (w.config as { data: { metric: string } }).data.metric)
    )
  ),
]

describe('template picker', () => {
  beforeEach(() => {
    catalog.ids = undefined
  })

  it('offers every template, in order, with what it is for and its widget count', () => {
    render(<TemplatePicker onUse={vi.fn()} />)
    const buttons = screen.getAllByRole('button', { name: /^Use template / })
    expect(buttons).toHaveLength(DASHBOARD_TEMPLATES.length)
    const appsec = screen.getByTestId('template-appsec')
    expect(within(appsec).getByText('Code security')).toBeInTheDocument()
    expect(within(appsec).getByText(/^For AppSec/)).toBeInTheDocument()
    expect(within(appsec).getByText('8 widgets')).toBeInTheDocument()
    // Each button names its template for a screen reader.
    expect(
      screen.getByRole('button', { name: 'Use template Platform operations' })
    ).toBeInTheDocument()
  })

  it('a copy carries the name, description, columns and the widgets own titles', async () => {
    const onUse = vi.fn<(c: TemplateChoice) => void>()
    render(<TemplatePicker onUse={onUse} />)
    await userEvent.click(screen.getByRole('button', { name: 'Use template Code security' }))
    const choice = onUse.mock.calls[0][0]
    expect(choice.name).toBe('Code security')
    expect(choice.description).toMatch(/^For AppSec/)
    expect(choice.columns).toBe(4)
    const titles = choice.layout.map((w) => (w.config as { title?: string }).title)
    expect(titles[0]).toBe('Open code findings')
    expect(titles[1]).toBe('Exposed secrets')
    // Reading order: y follows the template order.
    expect(choice.layout.map((w) => w.y)).toEqual(choice.layout.map((_, i) => i))
  })

  it('says how many widgets a module that is off hides, and leaves out a template with none left', () => {
    // Everything but the sensors module's metric and the threat-intel one.
    catalog.ids = allMetrics().filter(
      (m) => m !== 'sensors.state' && m !== 'intel.emerging_threats'
    )
    const first = render(<TemplatePicker onUse={vi.fn()} />)
    const ops = screen.getByTestId('template-operations')
    expect(within(ops).getByText('5 widgets (1 hidden: their module is off)')).toBeInTheDocument()
    const appsec = screen.getByTestId('template-appsec')
    expect(within(appsec).getByText('8 widgets')).toBeInTheDocument()
    first.unmount()

    // A catalog that offers none of a template's metrics drops the card.
    catalog.ids = ['findings.open']
    const { unmount } = render(<TemplatePicker onUse={vi.fn()} />)
    expect(screen.queryAllByTestId('template-executive')).toHaveLength(0)
    unmount()
  })

  it('disables every button while a copy is being made', () => {
    render(<TemplatePicker busy onUse={vi.fn()} />)
    for (const b of screen.getAllByRole('button', { name: /^Use template / }))
      expect(b).toBeDisabled()
  })
})
