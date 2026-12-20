import { describe, it, expect } from 'vitest'
import {
  TEMPLATE_PRESETS,
  TEMPLATE_VARIABLES,
  detailLevelOf,
  presetOf,
  templateIssueNote,
} from '../message-template'

describe('message template settings', () => {
  it('presets use only the closed variable set', () => {
    for (const p of TEMPLATE_PRESETS) {
      for (const m of (p.template ?? '').matchAll(/\{([a-z_]+)\}/g)) {
        expect(TEMPLATE_VARIABLES as readonly string[]).toContain(m[1])
      }
    }
  })

  it('never offers a rendered-output placeholder', () => {
    const all = TEMPLATE_PRESETS.map((p) => p.template ?? '').join('\n')
    for (const gone of ['severity_emoji', 'url', 'body', 'timestamp']) {
      expect(all).not.toContain(`{${gone}}`)
    }
  })

  it('maps stored templates to presets', () => {
    expect(presetOf('')).toBe('default')
    expect(presetOf(undefined)).toBe('default')
    expect(presetOf('{asset}: {what}\n{next_step}')).toBe('short')
    expect(presetOf('{title} on {asset}')).toBe('custom')
  })

  it('reads unknown levels as standard', () => {
    expect(detailLevelOf('minimal')).toBe('minimal')
    expect(detailLevelOf(undefined)).toBe('standard')
    expect(detailLevelOf('everything')).toBe('standard')
  })
})

describe('templateIssueNote', () => {
  const t = (key: string, fallback?: string, vars?: Record<string, unknown>) =>
    (fallback ?? key).replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k] ?? `{${k}}`))

  it('says nothing when the layout is fine', () => {
    expect(templateIssueNote(undefined, t)).toBeNull()
  })

  it('says a layout with unknown variables is not used, naming them', () => {
    const note = templateIssueNote(
      { code: 'unknown_variables', variables: ['owner', 'team'], default_layout: true },
      t
    )
    expect(note?.tone).toBe('error')
    expect(note?.short).toBe('Message layout is not valid')
    expect(note?.text).toContain('(owner, team)')
    expect(note?.text).toContain('default layout')
  })

  it('says a layout with old variables still works but needs an update', () => {
    const note = templateIssueNote(
      { code: 'old_variables', variables: ['body', 'url'], default_layout: false },
      t
    )
    expect(note?.tone).toBe('muted')
    expect(note?.text).toContain('body, url')
  })

  it('shows only variable-shaped names', () => {
    const note = templateIssueNote(
      {
        code: 'unknown_variables',
        variables: ['owner', '<b>x</b>', 'alice@example.com'],
        default_layout: true,
      },
      t
    )
    expect(note?.text).toContain('(owner)')
    expect(note?.text).not.toMatch(/alice|<b>/)
  })

  it('reads any other code as an invalid layout', () => {
    expect(templateIssueNote({ code: 'invalid', default_layout: true }, t)?.text).toContain(
      'misplaced brace'
    )
  })
})
