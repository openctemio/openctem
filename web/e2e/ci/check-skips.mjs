/**
 * Fails when a Playwright run skipped a test that e2e/ci/skips.txt does not
 * name: a test that skips itself for missing data looks like a pass.
 *
 *   node e2e/ci/check-skips.mjs <report.json> [skips.txt]
 *
 * <report.json> is the run's own JSON report. Without one, or with one that
 * holds no test, it fails: no result is no proof. A listed test of a spec file
 * in the report that was not skipped is a warning: its line can go.
 */
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const LIST = path.join(path.dirname(fileURLToPath(import.meta.url)), 'skips.txt')

const keyOf = (file, title) => `${file} | ${title}`

/** Map of "file | title" to { owner, reason }. */
export function parseList(text) {
  const out = new Map()
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim()
    if (!line || line.startsWith('#')) return
    const parts = line.split(' | ').map((p) => p.trim())
    if (parts.length !== 4 || parts.some((p) => !p))
      throw new Error(`skips.txt line ${i + 1}: want "spec file | test | owner | reason"`)
    const [file, title, owner, reason] = parts
    const key = keyOf(file, title)
    if (out.has(key)) throw new Error(`skips.txt line ${i + 1}: named twice`)
    out.set(key, { file, owner, reason })
  })
  return out
}

/** Every test of a Playwright JSON report: { file, key, skipped, reason }. */
export function testsOf(report) {
  const out = []
  const walk = (suite, titles) => {
    for (const spec of suite.specs ?? []) {
      const title = [...titles, spec.title].join(' > ')
      for (const t of spec.tests ?? []) {
        const said = (t.annotations ?? []).find((a) => a.type === 'skip' || a.type === 'fixme')
        out.push({
          file: spec.file,
          key: keyOf(spec.file, title),
          skipped: t.status === 'skipped',
          reason: said?.description || 'no reason given',
        })
      }
    }
    for (const s of suite.suites ?? []) walk(s, [...titles, s.title])
  }
  // The first level is the file itself.
  for (const file of report.suites ?? []) walk(file, [])
  return out
}

/** { errors, warnings } of one run against the list. */
export function check(report, list) {
  const tests = testsOf(report)
  if (tests.length === 0) return { errors: ['the report holds no test'], warnings: [] }
  const skipped = new Map(tests.filter((t) => t.skipped).map((t) => [t.key, t]))
  const files = new Set(tests.map((t) => t.file))
  return {
    errors: [...skipped.values()]
      .filter((t) => !list.has(t.key))
      .map((t) => `skipped, and not in e2e/ci/skips.txt: ${t.key} (${t.reason})`),
    warnings: [...list]
      .filter(([key, entry]) => files.has(entry.file) && !skipped.has(key))
      .map(([key]) => `in e2e/ci/skips.txt but not skipped, remove the line: ${key}`),
    skipped: skipped.size,
    total: tests.length,
  }
}

function main([reportFile, listFile = LIST]) {
  if (!reportFile) throw new Error('usage: check-skips.mjs <report.json> [skips.txt]')
  if (!existsSync(reportFile)) throw new Error(`no result file at ${reportFile}`)
  const text = readFileSync(reportFile, 'utf8')
  if (!text.trim()) throw new Error(`the result file ${reportFile} is empty`)
  const r = check(JSON.parse(text), parseList(readFileSync(listFile, 'utf8')))
  for (const w of r.warnings) console.log(`::warning::${w}`)
  for (const e of r.errors) console.log(`::error::${e}`)
  console.log(`${r.skipped ?? 0} of ${r.total ?? 0} tests skipped, ${r.errors.length} problem(s)`)
  return r.errors.length ? 1 : 0
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (e) {
    console.log(`::error::${e.message}`)
    process.exitCode = 1
  }
}
