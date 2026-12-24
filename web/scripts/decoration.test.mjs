// Tests for scripts/decoration.mjs: each rule, and the lines it must leave alone.
import { describe, expect, it } from 'vitest'
import { decorationOfLine, withoutImports } from './decoration.mjs'

describe('decorationOfLine', () => {
  it.each([
    ['<Sparkles className="size-4" />', 'sparkles'],
    ['icon={Wand2}', 'sparkles'],
    ['className="bg-gradient-to-r from-violet-600 to-indigo-600"', 'gradient'],
    ['className="from-primary/10 via-background to-background"', null],
    ['className="rounded-xl border"', 'rounded'],
    ['className="rounded-2xl"', 'rounded'],
    ['className="shadow-lg"', 'shadow'],
    ['className="text-xs uppercase"', 'uppercase'],
    ['<span className="animate-ping" />', 'motion'],
    ['<div className="size-10 rounded-full bg-primary/10">', 'circle'],
    ['const x = "✅ done"', 'emoji'],
  ])('%s breaks %s', (line, rule) => {
    const got = decorationOfLine(line)
    if (rule === null) expect(got).not.toContain('gradient')
    else expect(got).toContain(rule)
  })

  it.each([
    'className="rounded-lg shadow-overlay"',
    'className="rounded-md border"',
    '<Skeleton className="animate-pulse" />',
    '<span className="animate-pulse" />',
    'className="tracking-wide"',
    'className="tracking-tight"',
    '<span className="size-2 rounded-full bg-success" />',
    '<Avatar className="size-8 rounded-full" />',
    'className="text-body font-medium"',
    '// a note on Sparkles and shadow-lg',
    ' * rounded-xl is not allowed',
    'const mark = "© The MITRE Corporation ↔"',
  ])('leaves %s alone', (line) => {
    expect(decorationOfLine(line)).toEqual([])
  })

  it('reads "decoration-ok: reason" as an exception', () => {
    expect(decorationOfLine('className="rounded-xl" // decoration-ok: image mask')).toEqual([])
  })

  it('does not read emoji in a .ts file (a log line)', () => {
    expect(decorationOfLine('console.log("🍪 cookies")', false)).toEqual([])
  })

  it('does not count an import of the icon, and keeps line numbers', () => {
    const src = "import {\n  Sparkles,\n  Check,\n} from 'lucide-react'\nconst a = 1\n"
    const out = withoutImports(src)
    expect(out.split('\n')).toHaveLength(src.split('\n').length)
    expect(out).not.toContain('Sparkles')
    expect(out).toContain('const a = 1')
  })
})
