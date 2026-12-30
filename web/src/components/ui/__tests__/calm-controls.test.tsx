import { Layers } from 'lucide-react'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { buttonVariants } from '../button'
import { Checkbox } from '../checkbox'
import { Input } from '../input'
import { RadioGroup, RadioGroupItem } from '../radio-group'
import { Select, SelectTrigger, SelectValue } from '../select'
import { Textarea } from '../textarea'
import { toggleVariants } from '../toggle'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { ToolbarSelect } from '@/features/shared/components/toolbar-select'

/**
 * Calm controls ("Buttons and fields" in web/docs/ui-style-contract.md): a button
 * has a pale border (its own token, a step brighter in dark), a field a clear one (3:1, contrast.test.ts), both sit on
 * the card surface, and only floating layers cast a shadow.
 */

const SRC = join(__dirname, '../../..')

const classes = (el: Element) => el.getAttribute('class')!.split(/\s+/)

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return e.name === '__tests__' ? [] : sources(path)
    return /\.tsx?$/.test(e.name) ? [path] : []
  })
}

const offenders = (re: RegExp) =>
  sources(SRC)
    .filter((f) =>
      readFileSync(f, 'utf8')
        .split('\n')
        .some((line) => re.test(line))
    )
    .map((f) => f.slice(SRC.length + 1))

describe('buttons', () => {
  const variants = ['default', 'signal', 'destructive', 'destructive-outline', 'secondary'] as const

  it.each(['outline', 'toggle'] as const)(
    '%s: the button border on the card surface',
    (variant) => {
      const c = buttonVariants({ variant }).split(/\s+/)
      expect(c).toContain('border-button-border')
      expect(c).toContain('bg-card')
      expect(c.join(' ')).not.toMatch(/shadow-(xs|sm|md)|bg-input|border-input/)
    }
  )

  it.each(variants)('%s casts no shadow and takes no field colour', (variant) => {
    expect(buttonVariants({ variant })).not.toMatch(/shadow-(xs|sm|md)|bg-input|border-input/)
  })

  it('an outline toggle is a button: the button border, no shadow', () => {
    const c = toggleVariants({ variant: 'outline' }).split(/\s+/)
    expect(c).toContain('border-button-border')
    expect(c).toContain('bg-card')
    expect(c.join(' ')).not.toMatch(/shadow-(xs|sm|md)|border-input/)
  })

  it('a filter token is a button: the same edge', () => {
    const { container } = render(
      <FilterSelect
        label="State"
        value="a"
        onChange={() => {}}
        options={[{ value: 'a', label: 'Open' }]}
      />
    )
    expect(classes(container.querySelector('[data-slot="filter-select"]')!)).toContain(
      'border-button-border'
    )
  })

  it.each(['default', 'signal', 'destructive', 'secondary'] as const)(
    '%s, a filled button, keeps an edge in forced colours',
    (variant) => {
      expect(buttonVariants({ variant }).split(/\s+/)).toContain('forced-colors:border')
    }
  )

  it('a toolbar choice is a button, not a field', () => {
    const { container } = render(
      <ToolbarSelect
        icon={Layers}
        label="Group by"
        value="a"
        onValueChange={() => {}}
        options={[{ value: 'a', label: 'Asset' }]}
      />
    )
    const c = classes(container.querySelector('[data-slot="select-trigger"]')!)
    expect(c).toContain('border-button-border')
    expect(c).not.toContain('border-input')
  })
})

describe('fields', () => {
  const fields = {
    input: () => <Input aria-label="f" />,
    textarea: () => <Textarea aria-label="f" />,
    select: () => (
      <Select>
        <SelectTrigger aria-label="f">
          <SelectValue />
        </SelectTrigger>
      </Select>
    ),
    checkbox: () => <Checkbox aria-label="f" />,
    radio: () => (
      <RadioGroup>
        <RadioGroupItem value="a" aria-label="f" />
      </RadioGroup>
    ),
  }

  it.each(Object.entries(fields))('%s: clear border on the card surface', (_name, Field) => {
    const { getByLabelText } = render(<Field />)
    const c = classes(getByLabelText('f'))
    expect(c).toContain('border-input')
    expect(c).toContain('bg-card')
    expect(c.join(' ')).not.toMatch(/shadow-(xs|sm)|bg-input\/|(^| )bg-transparent/)
  })

  it('no file tints a field or a button with the border colour', () => {
    expect(offenders(/bg-input\/(30|50)/)).toEqual([])
  })

  it('no hand-made field keeps a shadow', () => {
    expect(offenders(/border-input.*shadow-xs|shadow-xs.*border-input/)).toEqual([])
  })
})
