// Decoration on page content (web/docs/ui-style-contract.md,
// section 10, rule R11 and R12). Counted per file and rule in page, feature and
// shared component code (src, console/src; not the kit in components/ui, not tests):
//   sparkles   the Sparkles or Wand icons (Sparkles is the AI icon, nothing else)
//   gradient   a gradient on a surface, text or button (bg-gradient-to-*, from-*, via-*)
//   shadow     shadow-lg, shadow-xl, shadow-2xl on page content (overlays come from the kit)
//   rounded    rounded-xl, rounded-2xl, rounded-3xl on page content (radii are 4 / 6 / 8)
//   uppercase  an uppercase label
//   motion     animate-ping, animate-bounce (a skeleton or a live indicator may pulse)
//   circle     an icon or figure in a tinted circle (rounded-full, 24 px or more, with a background)
//   emoji      an emoji in a .tsx file (screen code; a log line in .ts is not read)
// A real exception says why on its line: `decoration-ok: <reason>`.
// usage: node scripts/decoration.mjs [--files] [--rules]   (from web/)
// src/lib/__tests__/decoration-ratchet.test.ts keeps the count per file and rule at or
// below scripts/decoration-debt.json.
import { readFileSync } from 'node:fs'
import { execSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const RULES = {
  sparkles: /\b(Sparkles|Wand2?|WandSparkles)\b/,
  gradient: /\b(bg-gradient-to-[a-z]+|bg-linear-to-[a-z]+|(from|via|to)-[a-z]+-\d+)\b/,
  shadow: /\bshadow-(lg|xl|2xl)\b/,
  rounded: /\brounded-(xl|2xl|3xl)\b/,
  uppercase: /\buppercase\b/,
  motion: /\banimate-(ping|bounce)\b/,
  emoji: /[\u{1F300}-\u{1FAFF}\u{2705}\u{274C}\u{2728}\u{26A0}\u{2B50}]/u,
}

const BIG_SIZE = /\b(size-([6-9]|\d{2,})|h-([6-9]|\d{2,}) w-([6-9]|\d{2,}))\b/
const TINT = /\bbg-[a-z][a-z-]*(\/\d+)?\b/

/** The rules one source line breaks. */
export function decorationOfLine(line, tsx = true) {
  const t = line.trim()
  if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) return []
  if (line.includes('decoration-ok:')) return []
  const out = []
  for (const [rule, re] of Object.entries(RULES)) {
    if (!re.test(line)) continue
    if (rule === 'emoji' && !tsx) continue
    out.push(rule)
  }
  if (/\brounded-full\b/.test(line) && BIG_SIZE.test(line) && TINT.test(line)) out.push('circle')
  return out
}

/** Blank the import statements, keeping the line numbers. */
export function withoutImports(src) {
  return src.replace(/^import[\s\S]*?from\s+['"][^'"]+['"]\s*;?/gm, (m) => m.replace(/[^\n]/g, ''))
}

/** file -> { rule: count } for every file with a tell. */
export function findDecoration(web) {
  const files = execSync(
    "git ls-files 'src/*.tsx' 'src/*.ts' 'console/src/*.tsx' 'console/src/*.ts'",
    {
      cwd: web,
      encoding: 'utf8',
    }
  )
    .split('\n')
    .filter(
      (f) =>
        f &&
        !/__tests__|\.test\.tsx?$|\.stories\.tsx?$|\.d\.ts$/.test(f) &&
        !/^(console\/)?src\/components\/ui\//.test(f) &&
        !/\/generated\//.test(f)
    )
  const found = {}
  for (const f of files) {
    const lines = withoutImports(readFileSync(path.join(web, f), 'utf8')).split('\n')
    for (const line of lines) {
      for (const rule of decorationOfLine(line, f.endsWith('.tsx'))) {
        found[f] ??= {}
        found[f][rule] = (found[f][rule] ?? 0) + 1
      }
    }
  }
  return found
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  const found = findDecoration(web)
  const total = {}
  for (const [f, rules] of Object.entries(found))
    for (const [r, n] of Object.entries(rules)) {
      total[r] = (total[r] ?? 0) + n
      if (process.argv.includes('--files')) console.log(`${f}\t${r}\t${n}`)
    }
  console.log(JSON.stringify(total))
  console.log(
    `decoration: ${Object.values(total).reduce((a, b) => a + b, 0)} in ${Object.keys(found).length} files`
  )
}
