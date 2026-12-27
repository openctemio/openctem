import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { Input } from '@/components/ui/input'
import { DangerZone, DangerZoneItem } from '../danger-zone'
import { SecretField } from '../secret-field'
import {
  SETTINGS_ROW_BESIDE,
  SETTINGS_ROW_TEXT,
  SettingsBlock,
  SettingsField,
  SettingsFieldGrid,
  SettingsRow,
  SettingsSwitchRow,
} from '../settings-fields'
import { SettingsPage } from '../settings-page'
import { SettingsSection } from '../settings-section'

vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/components/layout/phone-bar-title', () => ({ usePhoneBarTitle: () => undefined }))

describe('SettingsSection framed', () => {
  it('names the section by its heading and shows the description, meta and actions', () => {
    render(
      <SettingsSection
        framed
        id="org"
        title="Organization information"
        description="How it is named"
        meta="Last changed by Minh"
        actions={<button>Do</button>}
      >
        <SettingsBlock>body</SettingsBlock>
      </SettingsSection>
    )
    const section = screen.getByRole('region', { name: 'Organization information' })
    expect(section).toHaveAttribute('data-slot', 'settings-section')
    expect(screen.getByText('How it is named')).toBeInTheDocument()
    expect(screen.getByText('Last changed by Minh')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Do' })).toBeInTheDocument()
  })
})

describe('SettingsField', () => {
  it('ties the label, the hint and the error to the control', () => {
    render(
      <SettingsFieldGrid>
        <SettingsField
          label="Bucket name"
          hint="Lowercase"
          error="Enter a bucket name"
          lock="Owner only"
        >
          {(control) => <Input {...control} />}
        </SettingsField>
      </SettingsFieldGrid>
    )
    const input = screen.getByLabelText('Bucket name')
    expect(input).toHaveAttribute('aria-invalid', 'true')
    expect(input).toHaveAccessibleDescription('Enter a bucket name Lowercase')
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a bucket name')
    expect(screen.getByText('Owner only')).toBeInTheDocument()
  })

  it('carries no invalid mark and no description without an error or a hint', () => {
    render(<SettingsField label="Region">{(control) => <Input {...control} />}</SettingsField>)
    const input = screen.getByLabelText('Region')
    expect(input).not.toHaveAttribute('aria-invalid')
    expect(input).not.toHaveAttribute('aria-describedby')
  })
})

describe('SettingsRow and SettingsSwitchRow', () => {
  it('draws the label, the hint and the control', () => {
    render(
      <SettingsRow label="Logo" hint="PNG, JPEG or WebP">
        <button>Upload</button>
      </SettingsRow>
    )
    expect(screen.getByText('Logo')).toBeInTheDocument()
    expect(screen.getByText('PNG, JPEG or WebP')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Upload' })).toBeInTheDocument()
  })

  it('names the switch by the label, describes it by the hint, and reports changes', () => {
    const onChange = vi.fn()
    render(
      <SettingsSwitchRow
        label="Reopen when seen again"
        hint="A closed finding returns to Confirmed"
        checked={false}
        onCheckedChange={onChange}
      />
    )
    const sw = screen.getByRole('switch', { name: 'Reopen when seen again' })
    expect(sw).toHaveAccessibleDescription('A closed finding returns to Confirmed')
    fireEvent.click(sw)
    expect(onChange).toHaveBeenCalledWith(true)
  })

  it('keeps a switch beside its label on a phone, at the end of the first line', () => {
    render(
      <SettingsSwitchRow
        label="Allow out-of-band interaction checks"
        hint="A long hint that wraps over several lines on a phone"
        checked
        onCheckedChange={() => {}}
      />
    )
    const row = screen.getByRole('switch').closest('[data-slot=settings-row]') as HTMLElement
    // One wrapping line (no flex-col stack below 45rem), items at the top: the
    // switch sits beside the text's 13rem basis, level with the label.
    expect(row.className).toContain(SETTINGS_ROW_BESIDE)
    expect(row.className).not.toContain('flex-col')
    expect(row.firstElementChild?.className).toBe(SETTINGS_ROW_TEXT)
    const box = screen.getByRole('switch').parentElement as HTMLElement
    expect(box.className).toContain('shrink-0')
    expect(box.className).toContain('max-w-full')
    // From 45rem too the switch stays level with its label's first line (a
    // 20px line box), never centred on a long hint below it.
    expect(box.className).toContain('@[45rem]:has-[>[data-slot=switch]]:self-start')
    expect(box.className).toContain('has-[>[data-slot=switch]]:min-h-5')
  })

  it('centres a button control on its row from 45rem', () => {
    render(
      <SettingsRow label="Logo" hint="PNG">
        <button>Upload</button>
      </SettingsRow>
    )
    // The switch rule keys on a switch child, so a button row is untouched.
    const box = screen.getByRole('button').parentElement as HTMLElement
    expect(box.querySelector(':scope > [data-slot=switch]')).toBeNull()
  })

  it('puts a wide control under the text on a phone', () => {
    render(
      <SettingsRow label="Time zone" wide>
        <button>Pick</button>
      </SettingsRow>
    )
    const row = screen
      .getByRole('button', { name: 'Pick' })
      .closest('[data-slot=settings-row]') as HTMLElement
    expect(row.className).toContain('flex-col')
    expect(row.className).not.toContain(SETTINGS_ROW_BESIDE)
  })
})

describe('SecretField', () => {
  it('is masked, reveals what was typed on Show value, and never fills a stored value', () => {
    render(<SecretField aria-label="Access key" stored defaultValue="" />)
    const input = screen.getByLabelText('Access key')
    expect(input).toHaveAttribute('type', 'password')
    expect(input).toHaveValue('')
    expect(input).toHaveAttribute('placeholder', 'Stored, never shown')
    expect(input).toHaveAttribute('autocomplete', 'off')
    fireEvent.click(screen.getByRole('button', { name: 'Show value' }))
    expect(input).toHaveAttribute('type', 'text')
    fireEvent.click(screen.getByRole('button', { name: 'Hide value' }))
    expect(input).toHaveAttribute('type', 'password')
  })

  it('disables the reveal button with the field', () => {
    render(<SecretField aria-label="Secret key" disabled />)
    expect(screen.getByRole('button', { name: 'Show value' })).toBeDisabled()
  })
})

describe('DangerZone', () => {
  it('is a titled section with one row per action', () => {
    render(
      <DangerZone description="Shown to the owner only.">
        <DangerZoneItem
          title="Delete this organization"
          description="Closes it"
          action={<button>Delete</button>}
        />
      </DangerZone>
    )
    expect(screen.getByRole('heading', { level: 2, name: 'Danger zone' })).toBeInTheDocument()
    expect(screen.getByText('Shown to the owner only.')).toBeInTheDocument()
    expect(screen.getByText('Delete this organization')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument()
  })

  it('takes a heading level for a sheet', () => {
    render(
      <DangerZone as="h3">
        <DangerZoneItem title="Remove" action={<button>Remove</button>} />
      </DangerZone>
    )
    expect(screen.getByRole('heading', { level: 3, name: 'Danger zone' })).toBeInTheDocument()
  })
})

describe('SettingsPage', () => {
  it('renders one h1, the sections in the settings column and the view-only notice', () => {
    render(
      <SettingsPage title="General" description="Name and logo" readOnly>
        <SettingsSection framed id="a" title="Organization information" />
      </SettingsPage>
    )
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
    expect(screen.getByRole('heading', { level: 1, name: 'General' })).toBeInTheDocument()
    expect(screen.getByText(/View only/)).toBeInTheDocument()
    const column = document.querySelector('[data-slot="settings-column"]') as HTMLElement
    // The page is the form width: the column is the page's, not its own.
    expect(column.closest('[data-page-width="form"]')).not.toBeNull()
    expect(column).toContainElement(
      screen.getByRole('region', { name: 'Organization information' })
    )
  })

  it('keeps a banner that renders nothing out of the page rhythm', () => {
    const Nothing = () => null
    render(
      <SettingsPage title="Members" banners={<Nothing />}>
        <SettingsSection framed id="a" title="People" />
      </SettingsPage>
    )
    const wrap = document.querySelector('[data-slot="settings-banners"]') as HTMLElement
    expect(wrap).toBeEmptyDOMElement()
    expect(wrap.className).toContain('empty:hidden')
  })

  it('with a lead: tabs under the title, then one row that also says view only', () => {
    render(
      <SettingsPage
        title="Teams"
        tabs={<div data-testid="tabs" />}
        lead="Teams decide which assets a person sees"
        description="Organize members into teams."
        readOnly
      >
        <SettingsSection framed id="a" title="All teams" />
      </SettingsPage>
    )
    const lead = document.querySelector('[data-slot="page-lead"]') as HTMLElement
    const after = Node.DOCUMENT_POSITION_FOLLOWING
    expect(screen.getByTestId('tabs').compareDocumentPosition(lead) & after).toBeTruthy()
    expect(lead).toHaveTextContent('View only')
    // Said once: no notice and no description row beside it.
    expect(screen.getAllByText(/View only/)).toHaveLength(1)
    expect(screen.queryByText('Organize members into teams.')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'About this page' }))
    const panel = screen.getByRole('dialog')
    expect(panel).toHaveTextContent('Teams decide which assets a person sees')
    expect(panel).toHaveTextContent('Organize members into teams.')
  })

  it('shows placeholders, not the sections, while loading', () => {
    render(
      <SettingsPage title="General" state="loading">
        <p>sections</p>
      </SettingsPage>
    )
    expect(screen.queryByText('sections')).toBeNull()
    expect(document.querySelector('[aria-busy="true"]')).toHaveAccessibleName('Loading General')
  })

  it('shows the load failure with Retry and never the sections', () => {
    const onRetry = vi.fn()
    render(
      <SettingsPage title="General" state="error" onRetry={onRetry}>
        <p>sections</p>
      </SettingsPage>
    )
    expect(screen.queryByText('sections')).toBeNull()
    expect(screen.getByRole('alert')).toHaveTextContent("Couldn't load General")
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalled()
  })

  it('has no wide option: every settings page uses the one form width', () => {
    // @ts-expect-error `wide` was removed: the frame owns the one width
    render(<SettingsPage title="Members" wide />)
    const stack = document.querySelector('[data-slot="page-stack"]') as HTMLElement
    expect(stack.dataset.pageWidth).toBe('form')
  })

  it('puts the header, the banners and the sections in one column, with no width of their own', () => {
    render(<SettingsPage title="General" banners={<p>banner</p>} />)
    const stack = document.querySelector('[data-slot="page-stack"]') as HTMLElement
    const column = document.querySelector('[data-slot="settings-column"]') as HTMLElement
    const header = document.querySelector('[data-slot="page-header"]') as HTMLElement
    const banners = document.querySelector('[data-slot="settings-banners"]') as HTMLElement
    // One width per page (the stack's): header actions end where the form ends.
    for (const el of [column, header, banners]) {
      expect(stack).toContainElement(el)
      expect(el.className).not.toMatch(/(^|\s)max-w-/)
    }
  })
})

describe('SettingsSection head and body', () => {
  it('puts the heading and the rows in their own boxes, the rows a width container', () => {
    render(
      <SettingsSection framed id="s" title="Mode" description="In force: On.">
        <p>row</p>
      </SettingsSection>
    )
    const section = document.querySelector('[data-slot="settings-section"]') as HTMLElement
    const [head, body] = Array.from(section.children) as HTMLElement[]
    expect(head.dataset.slot).toBe('settings-section-head')
    expect(body.dataset.slot).toBe('settings-section-body')
    expect(body.className).toContain('@container')
    expect(body).toHaveTextContent('row')
    // The description wraps at the one global measure, not a cap of its own.
    expect(screen.getByText('In force: On.').className).not.toMatch(/max-w-/)
  })

  it('draws the danger zone with the same head and body', () => {
    render(
      <DangerZone>
        <DangerZoneItem title="Remove" action={<button>Remove</button>} />
      </DangerZone>
    )
    const zone = document.querySelector('[data-slot="danger-zone"]') as HTMLElement
    expect(zone.querySelector(':scope > [data-slot="settings-section-head"]')).not.toBeNull()
    expect(zone.querySelector(':scope > [data-slot="settings-section-body"]')).not.toBeNull()
  })
})

describe('SettingsRow hint budget', () => {
  it('warns once in development when a hint runs over 15 words', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const long =
      'This hint explains far too much about how the setting works and every case it covers in detail.'
    render(<SettingsRow label="Range" hint={long} />)
    render(<SettingsRow label="Range again" hint={long} />)
    expect(warn).toHaveBeenCalledTimes(1)
    expect(warn.mock.calls[0][0]).toContain('hint')
    warn.mockRestore()
  })

  it('stays quiet for a short hint', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    render(<SettingsRow label="Range" hint="Largest range one scope entry may hold." />)
    expect(warn).not.toHaveBeenCalled()
    warn.mockRestore()
  })
})
