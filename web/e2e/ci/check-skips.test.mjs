// node --test web/e2e/ci
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { check, LIST, parseList } from './check-skips.mjs'
import { listSpecs } from './select.mjs'

const report = (...tests) => ({
  suites: [
    {
      title: 'specs/a.spec.ts',
      file: 'specs/a.spec.ts',
      specs: tests.map(([title, status, description]) => ({
        title,
        file: 'specs/a.spec.ts',
        tests: [{ status, annotations: description ? [{ type: 'skip', description }] : [] }],
      })),
      suites: [
        {
          title: 'block',
          specs: [{ title: 'inner', file: 'specs/a.spec.ts', tests: [{ status: 'skipped' }] }],
        },
      ],
    },
  ],
})
const listed = 'specs/a.spec.ts | block > inner | team | waits for a signal'

test('a listed skip passes', () => {
  const r = check(report(['one', 'expected']), parseList(listed))
  assert.deepEqual([r.errors, r.warnings, r.skipped, r.total], [[], [], 1, 2])
})

test('a skip that is not listed is an error with its reason', () => {
  const r = check(report(['one', 'skipped', 'no rows']), parseList(listed))
  assert.equal(r.errors.length, 1)
  assert.match(r.errors[0], /specs\/a\.spec\.ts \| one \(no rows\)/)
})

test('an entry taken out makes its skip an error', () => {
  assert.equal(check(report(), parseList('')).errors.length, 1)
})

test('a listed test that ran, or is gone, is a warning only', () => {
  const list = parseList(
    `${listed}\nspecs/a.spec.ts | one | team | why\nspecs/a.spec.ts | gone | team | why\nspecs/other.spec.ts | x | team | why`
  )
  const r = check(report(['one', 'expected']), list)
  assert.deepEqual(r.errors, [])
  assert.equal(r.warnings.length, 2)
})

test('a report without tests is an error', () => {
  assert.equal(check({ suites: [] }, parseList('')).errors.length, 1)
})

test('a line needs an owner and a reason, and a test is named once', () => {
  assert.throws(() => parseList('specs/a.spec.ts | one | team'), /line 1/)
  assert.throws(() => parseList(`${listed}\n${listed}`), /line 2: named twice/)
})

test('the command fails on a missing, empty or unreadable result file', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'skips-'))
  const script = fileURLToPath(new URL('./check-skips.mjs', import.meta.url))
  const run = (content) => {
    const f = path.join(dir, `${Math.random()}.json`)
    if (content !== null) writeFileSync(f, content)
    return spawnSync(process.execPath, [script, f], { encoding: 'utf8' }).status
  }
  assert.equal(run(null), 1)
  assert.equal(run(''), 1)
  assert.equal(run('{"suites":'), 1)
  assert.equal(run('{"suites":[]}'), 1)
  assert.equal(run(JSON.stringify(report()).replaceAll('skipped', 'expected')), 0)
})

test('the repository list is readable and names spec files that exist', () => {
  const list = parseList(readFileSync(LIST, 'utf8'))
  const specs = listSpecs().map((s) => (typeof s === 'string' ? s : s.file))
  for (const { file } of list.values())
    assert.ok(
      specs.some((s) => s.endsWith(file)),
      `${file} does not exist`
    )
})
