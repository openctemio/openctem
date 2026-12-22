// Tests for scripts/check-copy.mjs: each rule, and the strings it must leave alone.
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  checkValue,
  checkValueV2,
  checkVi,
  compareDebt,
  debtCounts,
  keyRole,
  restates,
  sentenceCount,
  wordCount,
} from './check-copy.mjs'

describe('checkValue', () => {
  it.each([
    ['Seamlessly connect your scanners', 'banned'],
    ['Leverage your data', 'banned'],
    ['Key revoked successfully', 'success'],
    ['Saved!', 'bang'],
    ['Not just a scanner, a platform', 'notjust'],
    ['EPSS — exploit prediction', 'emdash'],
    ['Open · 31', 'middot'],
    ['Request False Positive', 'titlecase'],
    ['Edit Suppression Rule', 'titlecase'],
    ['Show All {count} Lines', 'titlecase'],
  ])('%s breaks %s', (value, rule) => {
    expect(checkValue('x.key', value)).toContain(rule)
  })

  it.each([
    ['Key revoked.'],
    ['—'],
    ['Request a false positive'],
    ['Open in CISA KEV'],
    ['Connect Jira'],
    ['P0 and P1 findings'],
    ['CISA Known Exploited Vulnerability'],
    ['Settings, Roles'],
    ['e.g., Critical Finding Response'],
    ['Revealing the secret requires the Reveal Credential Secrets permission. Ask an admin.'],
    ['Mean time to remediate'],
  ])('%s is fine', (value) => {
    expect(checkValue('x.key', value)).toEqual([])
  })

  it('leaves the real security verbs alone', () => {
    expect(checkValue('admin.elevation.title', 'Elevate Your Access Now')).toEqual([])
  })
})

describe('keyRole', () => {
  it.each([
    ['x.saveButton', 'button'],
    ['x.tabs.overview', 'button'],
    ['x.tabs.label', 'label'],
    ['x.nameLabel', 'label'],
    ['x.columns.owner', 'label'],
    ['x.page.title', 'label'],
    ['x.deleteTitle', 'title'],
    ['x.emptyTitle', 'emptyTitle'],
    ['x.empty.description', 'emptyBody'],
    ['x.emptyHint', 'emptyBody'],
    ['x.rangeHint', 'hint'],
    ['x.help', 'hint'],
    ['x.page.description', 'pageDescription'],
    ['x.pageDescription', 'pageDescription'],
    ['x.deleteDesc', 'description'],
    ['x.toast.created', 'toast'],
    ['x.toast.createFailed', 'errorToast'],
    ['x.toastPendingHint', 'hint'],
    ['x.body', null],
  ])('%s is %s', (key, role) => {
    expect(keyRole(key)).toBe(role)
  })
})

describe('counting', () => {
  it('counts a plural placeholder as one word', () => {
    expect(wordCount('Removed {count, plural, one {# asset} other {# assets}} now')).toBe(3)
  })
  it('does not split on e.g. or decimals', () => {
    expect(sentenceCount('Use a range, e.g. 10.0.0.0/8 or 1.5 hosts.')).toBe(1)
    expect(sentenceCount('One. Two? Three.')).toBe(3)
  })
})

describe('checkValueV2 (UI rules v2)', () => {
  it.each([
    ['x.saveButton', 'Save the changes now please', 'length'],
    ['x.saveButton', 'Reconfigure organization sensors', 'length'],
    ['x.nameLabel', 'The name of the new rule', 'length'],
    ['x.title', 'The title of this whole long section', 'length'],
    ['x.deleteTitle', 'Delete this rule and every one of its many entries for good?', 'length'],
    ['x.emptyTitle', 'There is nothing at all to show here', 'length'],
    [
      'x.rangeHint',
      'The largest range a single scope entry may hold before it is split into chunks for scanning.',
      'length',
    ],
    ['x.rangeHint', 'Largest range. Default 65,536.', 'sentences'],
    [
      'x.page.description',
      'All the scans your organization runs, scheduled or on demand, in one list.',
      'length',
    ],
    ['x.deleteDesc', 'The rule is removed. Findings stay.', 'sentences'],
    ['x.toast.created', 'The rule was created and saved for you', 'length'],
    ['x.body', 'word '.repeat(41).trim(), 'length'],
    ['x.body', 'A; b; c', 'clauses'],
    ['x.body', 'One: a. Two: b. Three: c.', 'clauses'],
    ['x.toast.error', 'Please try again', 'please'],
    ['x.toast.error', 'Failed to save the rule', 'failedTo'],
    ['x.saving', 'Saving...', 'threedots'],
    [
      'x.confirmDesc',
      'The rule is turned off. The change is recorded in the audit log and administrators are emailed.',
      'auditline',
    ],
    ['x.confirmDesc', 'You will be asked to verify it is you first.', 'verifyline'],
    ['x.title', 'Organization posture', 'jargon'],
    ['x.leversLabel', 'Top levers', 'jargon'],
  ])('%s %j breaks %s', (key, value, rule) => {
    expect(checkValueV2(key, value)).toContain(rule)
  })

  it.each([
    ['x.saveButton', 'Save rule'],
    ['x.nameLabel', 'Rule name'],
    ['x.deleteTitle', 'Delete this rule?'],
    ['x.loadErrorTitle', 'Could not load the blocked names'],
    ['x.rangeHint', 'Largest range one scope entry may hold.'],
    ['x.deleteDesc', 'The rule stops matching new findings.'],
    ['x.toast.created', 'Rule created'],
    ['x.toast.createFailed', 'Could not create the rule. Check the name and try again.'],
    ['x.saving', 'Saving…'],
    ['auditLog.export.title', 'Export the audit log'],
    ['confirm.audited.tip', 'Recorded in the audit log with your name and the time.'],
    ['auth.stepUp.description', 'Verify it is you to continue.'],
    ['x.body', 'Use a range, e.g. 10.0.0.0/8.'],
  ])('%s %j is fine', (key, value) => {
    expect(checkValueV2(key, value)).toEqual([])
  })

  it('still applies the v1 rules', () => {
    expect(checkValueV2('x.toast.saved', 'Saved successfully')).toContain('success')
  })
})

describe('restates', () => {
  const dict = {
    'auth.login.title': 'Sign in',
    'auth.login.description': 'Enter your email and password to sign in to your account.',
    'x.rules.title': 'Detection rules',
    'x.rules.description': 'Rules that find products and secrets in scanned pages.',
    'x.rangeLabel': 'Maximum range',
    'x.rangeHint': 'The maximum range allowed.',
  }
  it('flags a description that only repeats its title', () => {
    expect(restates('auth.login.description', dict['auth.login.description'], dict)).toBe(true)
    expect(restates('x.rangeHint', dict['x.rangeHint'], dict)).toBe(true)
  })
  it('leaves a description that adds something', () => {
    expect(restates('x.rules.description', dict['x.rules.description'], dict)).toBe(false)
  })
})

describe('checkVi', () => {
  it('caps a button at 32 characters', () => {
    expect(checkVi('x.saveButton', 'Save rule', 'Lưu quy tắc phát hiện mới cho tổ chức')).toEqual([
      'viLength',
    ])
    expect(checkVi('x.saveButton', 'Save rule', 'Lưu quy tắc')).toEqual([])
  })
  it('caps a long string at 1.4x the English length', () => {
    const en = 'The largest range one scope entry may hold in this organization.'
    expect(checkVi('x.hint', en, 'x'.repeat(Math.ceil(en.length * 1.5)))).toEqual(['viLength'])
    expect(checkVi('x.hint', en, 'x'.repeat(en.length))).toEqual([])
  })
})

describe('copy debt ratchet', () => {
  const findings = [
    { key: 'a.x', rules: ['length', 'sentences'] },
    { key: 'a.y', rules: ['length'] },
    { key: 'b.z', rules: ['please'] },
  ]
  it('counts per namespace and rule', () => {
    expect(debtCounts(findings)).toEqual({ a: { length: 2, sentences: 1 }, b: { please: 1 } })
  })
  it('fails on a rise and reports a fall', () => {
    const { up, down } = compareDebt(
      { a: { length: 1, sentences: 2 } },
      { a: { length: 2, sentences: 1 }, b: { please: 1 } }
    )
    expect(up).toEqual(['a length: 1 -> 2', 'b please: 0 -> 1'])
    expect(down).toEqual(['a sentences: 2 -> 1'])
  })
})

// A pull request answers for what it raises, not for what develop already has.
describe('copy debt of a pull request', () => {
  const script = resolve('scripts/check-copy.mjs')
  const LONG = 'One two three four five six seven' // over the title budget of 6 words
  let repo = ''
  afterEach(() => rmSync(repo, { recursive: true, force: true }))

  const git = (...args) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], {
      cwd: repo,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  const commit = (en, debt) => {
    const write = (file, value) => {
      const path = join(repo, 'web', file)
      mkdirSync(dirname(path), { recursive: true })
      writeFileSync(path, JSON.stringify(value))
    }
    write('src/lib/i18n/dictionaries/en/a.json', en)
    write('src/lib/i18n/dictionaries/vi/a.json', {})
    write('scripts/copy-debt.json', debt)
    git('add', '.')
    git('commit', '-q', '--no-verify', '-m', 'x')
  }
  /** Runs the gate on a branch: develop's strings and debt, then the pull request's. */
  const gate = (develop, pr) => {
    repo = mkdtempSync(join(tmpdir(), 'check-copy-'))
    git('init', '-q', '-b', 'develop')
    commit(...develop)
    git('checkout', '-q', '-b', 'pr')
    commit(...pr)
    const run = spawnSync(process.execPath, [script, 'develop'], {
      cwd: join(repo, 'web'),
      encoding: 'utf8',
    })
    return { code: run.status, out: run.stdout }
  }

  it('fails on a rise the pull request makes', () => {
    const { code, out } = gate([{ 'a.x': 'Fine' }, {}], [{ 'a.x': 'Fine', 'a.title': LONG }, {}])
    expect(code).toBe(1)
    expect(out).toContain('this change raises the copy debt')
    expect(out).toContain('a length: 0 -> 1')
  })

  it('fails when a changed title makes an unchanged description repeat it', () => {
    // The string that breaks the rule is not one the pull request touched.
    const { code, out } = gate(
      [{ 'a.title': 'Reports', 'a.description': 'Manage your sensors' }, {}],
      [{ 'a.title': 'Sensors', 'a.description': 'Manage your sensors' }, {}]
    )
    expect(code).toBe(1)
    expect(out).toContain('a restates: 0 -> 1')
  })

  it('fails when the pull request raises the recorded number to cover its own rise', () => {
    const { code } = gate(
      [{ 'a.title': 'Reports', 'a.description': 'Manage your sensors' }, {}],
      [{ 'a.title': 'Sensors', 'a.description': 'Manage your sensors' }, { a: { restates: 1 } }]
    )
    expect(code).toBe(1)
  })

  it('only notes a rise develop already has', () => {
    const { code, out } = gate([{ 'a.title': LONG }, {}], [{ 'a.title': LONG, 'a.x': 'Fine' }, {}])
    expect(code).toBe(0)
    expect(out).toContain('note: develop is over the recorded copy debt')
    expect(out).toContain('a length: 0 -> 1')
  })

  it('fails on its own rise on top of one develop has, and names only its own', () => {
    const { code, out } = gate(
      [{ 'a.title': LONG }, {}],
      [{ 'a.title': LONG, 'a.b.title': LONG }, {}]
    )
    expect(code).toBe(1)
    expect(out).toContain('a length: 1 -> 2')
  })

  it('passes when nothing rises', () => {
    const { code, out } = gate([{ 'a.x': 'Fine' }, {}], [{ 'a.x': 'Fine too' }, {}])
    expect(code).toBe(0)
    expect(out).not.toContain('note:')
  })
})
