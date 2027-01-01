import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

/**
 * web/docs/ui/visual-style.md names files, tokens, classes and components. Each
 * name has to exist, so the page cannot keep describing something that is gone.
 */

const web = path.resolve(__dirname, '../../..')
const read = (file: string) => readFileSync(path.join(web, file), 'utf8')

const main = read('docs/ui/visual-style.md')
const lists = read('docs/ui/visual-style-lists.md')
// Checked together; each page keeps its own length limit.
const doc = `${main}\n${lists}`
const theme = read('src/styles/theme.css')
const globals = read('src/app/globals.css')

const names = [...doc.matchAll(/`([^`\n]+)`/g)].map((m) => m[1])
const files = names.filter((n) => n.startsWith('src/'))

describe('visual-style.md', () => {
  it('names files that exist', () => {
    expect(files.length).toBeGreaterThan(0)
    expect(files.filter((f) => !existsSync(path.join(web, f)))).toEqual([])
  })

  it('names tokens and classes that the styles declare', () => {
    const tokens = names.filter((n) => n.startsWith('--'))
    expect(tokens.filter((n) => !theme.includes(`${n}:`))).toEqual([])
    const classes = names.filter((n) => n.startsWith('.'))
    expect(classes.filter((n) => !globals.includes(`${n} {`))).toEqual([])
  })

  it('names components that the files it points to export', () => {
    const exported = names
      .map((n) => /^([A-Z][A-Za-z_]+|framed[A-Za-z]+)(\(.*\))?$/.exec(n)?.[1])
      .filter((n): n is string => Boolean(n))
    const source = files.map(read).join('\n')
    expect(exported.length).toBeGreaterThan(0)
    expect(
      exported.filter((n) => !new RegExp(`export (const|function) ${n}\\b`).test(source))
    ).toEqual([])
  })

  it('shows pictures and links that exist', () => {
    const targets = [...doc.matchAll(/\]\(([^)#]+)(#[^)]*)?\)/g)].map((m) => m[1])
    expect(targets.filter((t) => !existsSync(path.join(web, 'docs/ui', t)))).toEqual([])
  })

  it('is short, and found from the places people and assistants start at', () => {
    for (const page of [main, lists]) expect(page.split('\n').length).toBeLessThan(200)
    expect(main).toContain('visual-style-lists.md')
    for (const from of [
      'docs/README.md',
      'docs/ui-style-contract.md',
      'docs/ui/design-principles.md',
      'CLAUDE.md',
      '../.claude/skills/web-change/SKILL.md',
    ])
      expect(read(from), from).toContain('visual-style.md')
  })
})
