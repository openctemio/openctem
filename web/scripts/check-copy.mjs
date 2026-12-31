#!/usr/bin/env node
/**
 * Copy linter for the web console's English dictionaries (research/237 R12,
 * R18, R19; research/236 F5). It gates the strings a pull request ADDS or
 * CHANGES (compared with the merge base), the same model as the separator and
 * palette gates, so existing debt is fixed in clean-up PRs, not by blocking
 * every change. `--all` reports every string (the clean-up list).
 *
 *   node scripts/check-copy.mjs [base-ref]    gate changed strings (default origin/develop)
 *   node scripts/check-copy.mjs --all         list every finding, exit 0
 *   node scripts/check-copy.mjs --file <json> check one dictionary file (website en.json)
 *
 * Rules (English values):
 *   banned     marketing words: seamless, supercharge, effortless, empower,
 *              streamline, leverage, robust, powerful, delve, cutting-edge,
 *              next-gen, game-changer, revolutionize, elevate (as marketing)
 *   success    "successfully", "Success!"
 *   bang       a value ending in "!"
 *   notjust    "not just", "isn't just", "not only"
 *   emdash     an em dash inside a string (the lone "—" placeholder is fine)
 *   middot     a " · " separator
 *   titlecase  a short label (one phrase, up to 7 words) with three or more
 *              capitalised words in a row that are not a known proper noun
 *              (sentence case, research/236 C2)
 *
 * UI rules v2 (web/docs/ui-style-contract.md section 10, research/560):
 *   length     over the word budget of the key's role, read from its last
 *              segment (keyRole below): button/tab 3 words and 24 characters,
 *              label/column/nav row/page title 4, other titles 6 (a question
 *              or an error title 10), empty-state title 6, hint 15, empty-state
 *              body 15, page description 12, description 20, toast 6, error
 *              toast 12; any other string 40 (longer text goes to the docs)
 *   sentences  more than one sentence in a hint, description or empty-state body
 *   clauses    two or more semicolons, or three or more mid-sentence colons
 *   please     "please": ask plainly ("Enter a name")
 *   failedTo   "Failed to ...": errors start with "Could not"
 *   threedots  "..." instead of the ellipsis "…"
 *   auditline  a long string that restates "recorded in the audit log / every
 *              administrator is emailed": ConfirmDialog's `audited` mark says it
 *   verifyline "you will be asked to verify it's you": the re-verification
 *              step explains itself when it opens
 *   restates   a description, hint or empty body that repeats its title or
 *              label and adds four words or fewer
 *   jargon     a title, label or button using a word from the jargon list
 *   viLength   the Vietnamese value of a changed key runs over 1.4x the
 *              English length (strings of 60 characters or more), or over
 *              32 characters on a button or tab
 *
 * Old strings: scripts/copy-debt.json holds the count per namespace and rule
 * of every string that breaks a rule today. It may only go down, and a clean-up
 * lowers it with
 *   node scripts/check-copy.mjs --update-debt
 * A pull request fails for the rise it makes itself: a count above both the
 * strings and the recorded number at its merge base. A rise the base already
 * has is printed as a note, so one merge does not turn every open pull request
 * red, and raising the recorded number does not hide a rise.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'

const DICT_DIR = 'src/lib/i18n/dictionaries/en'
const VI_DIR = 'src/lib/i18n/dictionaries/vi'
const DEBT_FILE = 'scripts/copy-debt.json'

// Keys whose words are real security terms, not marketing.
const KEY_ALLOW = [/^admin\.users\.action\.unlock/, /^admin\.elevation\./]

const BANNED =
  /\b(seamless(ly)?|supercharge[sd]?|effortless(ly)?|empower(s|ed|ing)?|streamline[sd]?|leverag(e|es|ed|ing)|robust|powerful|delve[sd]?|cutting-edge|next-gen|game-changer|revolutioni[sz]e[sd]?)\b/i
const SUCCESS = /\bsuccessfully\b|\bsuccess!/i
const NOT_JUST = /\bnot just\b|\bisn't just\b|\bnot only\b/i

// Words that are capitalised by nature: products we integrate, standards,
// acronyms are caught by the all-caps test below.
const PROPER = new Set(
  `CISA Claude Tenable SC Qualys Defender Microsoft Entra Azure Google GitHub GitLab Bitbucket Jira Slack Teams
  Telegram Discord PagerDuty Opsgenie Splunk Elastic Sentinel Okta Burp OpenVAS Nmap Nuclei Trivy Semgrep
  Opengrep Kubernetes Docker Linux Windows AWS GCP OpenCTEM CTEM KEV EPSS CVSS CVE CWE OWASP NIST ISO SOC MITRE
  ATT&CK SARIF CTIS SCIM SAML OIDC OAuth TOTP WebAuthn Vietnamese English Monday Tuesday Wednesday Thursday
  Friday Saturday Sunday January February March April May June July August September October November December
  Cmd Ctrl Shift Enter Esc Tab I II III P0 P1 P2 P3`.split(/\s+/)
)
// Names that are Title Case by nature: catalog and standard names, and the
// console's own navigation paths ("Settings, Roles").
const PROPER_PHRASES =
  /Known Exploited Vulnerabilit|Cloudflare Turnstile|Access Control|Outdated Components|Authentication Failures|Integrity Failures|Monitoring Failures|Request Forgery|Cryptographic Failures|Security Misconfiguration|Insecure Design|^Settings, |^PRTG Network Monitor$|^Tenable Security Center$/
const SMALL = new Set(
  'a an and as at but by for from in into nor of on or per the to vs via with'.split(' ')
)

function stripPlaceholders(v) {
  return v.replace(/\{[^}]*\}/g, ' ').replace(/<[^>]*>/g, ' ')
}

/** ICU placeholders (nested plurals too) become one word "X"; tags go. */
function flatten(v) {
  let out = v.replace(/<[^>]*>/g, ' ')
  for (let prev = ''; prev !== out;) {
    prev = out
    out = out.replace(/\{[^{}]*\}/g, 'X')
  }
  return out
}

export function wordCount(v) {
  return flatten(v)
    .split(/\s+/)
    .filter((w) => /[\p{L}\p{N}]/u.test(w)).length
}

export function sentenceCount(v) {
  const s = flatten(v)
    .replace(/\b(e\.g|i\.e|etc|vs|approx|incl|no)\./gi, '$1')
    .replace(/\d\.\d/g, '0')
    .replace(/\.{3}|…/g, ' ')
  return s.split(/[.!?]+(?:\s+|$)/).filter((x) => /[\p{L}\p{N}]/u.test(x)).length
}

function titleCaseRun(v) {
  // Labels, titles and buttons only: short, one phrase. Prose names UI
  // controls and products ("the Reveal secrets permission"), which is fine.
  if (/^e\.g\.?/i.test(v) || /[.:;?]\s/.test(v) || PROPER_PHRASES.test(v)) return false
  const words = stripPlaceholders(v)
    .split(/[\s/]+/)
    .filter(Boolean)
  if (words.length > 7) return false
  let run = 0
  let best = 0
  for (let i = 0; i < words.length; i++) {
    const w = words[i].replace(/^[("'“]+|[)"'”.,:;!?]+$/g, '')
    if (!w) continue
    const cap = /^[A-Z][a-z]/.test(w) && !PROPER.has(w)
    if (cap && i > 0) {
      run++
      best = Math.max(best, run)
    } else if (SMALL.has(w) && run > 0) {
      // "Mean Time to Remediate": small words do not break a run
    } else {
      run = 0
    }
  }
  // The first word is always capitalised; a run of 2 after it = 3 in a row.
  return best >= 2
}

export function checkValue(key, value) {
  if (typeof value !== 'string' || KEY_ALLOW.some((r) => r.test(key))) return []
  const v = value.trim()
  const out = []
  if (BANNED.test(v)) out.push('banned')
  if (SUCCESS.test(v)) out.push('success')
  if (/!\s*$/.test(v) && !/^!/.test(v)) out.push('bang')
  if (NOT_JUST.test(v)) out.push('notjust')
  if (v.length > 1 && v.includes('—')) out.push('emdash')
  if (/\s·\s/.test(v)) out.push('middot')
  if (titleCaseRun(v)) out.push('titlecase')
  return out
}

/**
 * The role of a key, from its last segment (and its parent): what the string
 * is on screen, and so which word budget applies. null = no specific role.
 */
export function keyRole(key) {
  const segs = key.split('.')
  const last = segs[segs.length - 1]
  const parent = segs[segs.length - 2] || ''
  if (/empty|noResults|noMatch/i.test(last) || /^empty/i.test(parent)) {
    if (/title$/i.test(last)) return 'emptyTitle'
    if (/(body|desc|description|hint|text|message|empty|noResults|noMatch)$/i.test(last))
      return 'emptyBody'
  }
  if (/^(hint|help)$|(Hint|Help)$/.test(last)) return 'hint'
  if (/^(description|desc|subtitle)$|(Description|Desc|Subtitle)$/.test(last))
    return /^page$/i.test(parent) || /^page(Description|Desc|Subtitle)$/.test(last)
      ? 'pageDescription'
      : 'description'
  if (/^toasts?$/i.test(parent) || /toast/i.test(last))
    return /(failed|error)/i.test(last) ? 'errorToast' : 'toast'
  if (
    /^(button|cta)$|(Button|Cta)$/.test(last) ||
    (/^(tabs?|buttons?)$/i.test(parent) && !/(label|aria|failed|error)/i.test(last))
  )
    return 'button'
  if (
    /^(label|column|col|heading|header)$|(Label|Column|Heading|Header)$/.test(last) ||
    /^(nav|sidebar|columns?|cols)$/i.test(parent)
  )
    return 'label'
  if (/^title$|Title$/.test(last))
    return /^page$/i.test(parent) || last === 'pageTitle' ? 'label' : 'title'
  return null
}

// Word budgets per role (UI rules v2, R2). `long` is the budget of a title
// that is a question or an error ("Delete this rule?", "Could not load ...").
const BUDGET = {
  button: { words: 3, chars: 24 },
  label: { words: 4 },
  title: { words: 6, long: 10 },
  emptyTitle: { words: 6 },
  emptyBody: { words: 15, sentences: 1 },
  hint: { words: 15, sentences: 1 },
  pageDescription: { words: 12, sentences: 1 },
  description: { words: 20, sentences: 1 },
  toast: { words: 6 },
  errorToast: { words: 12 },
}
const ANY_BUDGET = 40

const PLEASE = /\bplease\b/i
const FAILED_TO = /(^|[.:!?]\s+)Failed to\b/
const AUDIT_LINE =
  /\b(recorded in the audit log|written to the audit log|is audited|are audited|(every|all|other) (platform )?(administrators?|admins|owners) (is|are|gets?) (e-?mailed|notified))\b/i
const VERIFY_LINE =
  /\b(you('ll| will) be asked (to|for)|asks? you to (verify|confirm|sign in|enter your)|(confirm|verify) your identity|verify (it'?s|it is) you)\b/i
const VERIFY_KEYS =
  /(^auth\.|^errors\.auth|stepUp|stepup|reauth|reAuth|reverif|verifyIdentity|session)/
const JARGON =
  /\b(posture|levers?|enrichment|dispositioned|disposition|operationali[sz]\w*|synerg\w*|holistic|ingestion)\b/i
const STOP = new Set(
  `a an and are as at be by can for from has have in into is it its of on or that the their them this
  these those to was we what when which will with you your yours our not no all any each only may
  how here there where`.split(/\s+/)
)

function contentWords(v) {
  return new Set(
    flatten(v)
      .toLowerCase()
      .split(/[^\p{L}\p{N}]+/u)
      .filter((w) => w.length > 1 && !STOP.has(w))
      .map((w) => w.replace(/(ies)$/, 'y').replace(/s$/, ''))
  )
}

/** The key of the title or label a description, hint or empty body belongs to. */
export function siblingTitleKey(key) {
  const m = key.match(/^(.*?)(description|desc|subtitle|hint|help|body)$/i)
  if (!m) return []
  const [, head, tail] = m
  const cap = head.length && !head.endsWith('.')
  const t = cap ? 'Title' : 'title'
  const l = cap ? 'Label' : 'label'
  return /^(hint|help)$/i.test(tail) ? [head + l, head + t] : [head + t]
}

/** A description that says nothing its title does not (R4). */
export function restates(key, value, dict) {
  const role = keyRole(key)
  if (!['description', 'pageDescription', 'hint', 'emptyBody'].includes(role)) return false
  for (const tk of siblingTitleKey(key)) {
    const title = dict[tk]
    if (typeof title !== 'string') continue
    const tw = contentWords(title)
    if (!tw.size) continue
    const dw = contentWords(value)
    if (![...tw].every((w) => dw.has(w))) continue
    const extra = [...dw].filter((w) => !tw.has(w)).length
    if (extra <= 4) return true
  }
  return false
}

/** UI rules v2 on top of checkValue. `dict` (the whole en catalog) enables `restates`. */
export function checkValueV2(key, value, dict = {}) {
  const out = checkValue(key, value)
  if (typeof value !== 'string' || KEY_ALLOW.some((r) => r.test(key))) return out
  const v = value.trim()
  const role = keyRole(key)
  const words = wordCount(v)
  const b = BUDGET[role]
  if (b) {
    let max = b.words
    if (b.long && (/\?\s*$/.test(v) || /(error|failed|warning)/i.test(key.split('.').pop())))
      max = b.long
    if (words > max || (b.chars && flatten(v).length > b.chars)) out.push('length')
    if (b.sentences && sentenceCount(v) > b.sentences) out.push('sentences')
  } else if (words > ANY_BUDGET) out.push('length')
  if ((v.match(/;/g) || []).length >= 2 || (v.match(/:\s/g) || []).length >= 3) out.push('clauses')
  if (PLEASE.test(v)) out.push('please')
  if (FAILED_TO.test(v)) out.push('failedTo')
  if (v.includes('...')) out.push('threedots')
  if (words >= 10 && !/^(auditLog\.|confirm\.audited\.)/.test(key) && AUDIT_LINE.test(v))
    out.push('auditline')
  if (words >= 6 && !VERIFY_KEYS.test(key) && VERIFY_LINE.test(v)) out.push('verifyline')
  if (restates(key, v, dict)) out.push('restates')
  if (['button', 'label', 'title'].includes(role) && JARGON.test(v)) out.push('jargon')
  return out
}

/** Vietnamese length against English (R2: vi checked in characters). */
export function checkVi(key, en, vi) {
  if (typeof en !== 'string' || typeof vi !== 'string') return []
  const e = flatten(en.trim())
  const t = flatten(vi.trim())
  if (keyRole(key) === 'button') return t.length > 32 ? ['viLength'] : []
  return e.length >= 60 && t.length > e.length * 1.4 ? ['viLength'] : []
}

function readJSON(text) {
  try {
    return JSON.parse(text)
  } catch {
    return {}
  }
}

function baseDict(ref, file) {
  try {
    return readJSON(
      execFileSync('git', ['show', `${ref}:web/${file}`], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      })
    )
  } catch {
    try {
      return readJSON(
        execFileSync('git', ['show', `${ref}:./${file}`], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        })
      )
    } catch {
      return {}
    }
  }
}

const RULE_HELP = {
  banned: 'a marketing word: say what it does in plain words',
  success: '"successfully": state the fact in past tense ("Key revoked.")',
  bang: 'an exclamation mark: plain statements only',
  notjust: '"not just / not only": say the one thing',
  emdash: 'an em dash: use two sentences, a colon or a comma (the lone placeholder is fine)',
  middot: 'a middle-dot separator: separate elements instead',
  titlecase: 'Title Case: write labels and headings in sentence case',
  length:
    'over the word budget of its role (button 3, label 4, title 6, hint 15, description 20, toast 6; section 10 of web/docs/ui-style-contract.md): cut it, move the rest to the docs behind LearnMoreLink or into a HintText tooltip',
  sentences: 'one sentence in a hint, description or empty state: move the rest to the docs',
  clauses: 'stacked clauses (semicolons, colons): split it or cut it',
  please: '"please": ask plainly ("Enter a name")',
  failedTo: '"Failed to": errors start with "Could not"',
  threedots: '"...": use the ellipsis character "…"',
  auditline: 'an audit or notification sentence: use ConfirmDialog `audited` (the mark says it)',
  verifyline:
    'a "you will be asked to verify" sentence: the re-verification step says it when it opens',
  restates: 'repeats its title or label: delete it or say something new',
  jargon: 'jargon in a title, label or button: use the plain word (docs/ui/copy.md)',
  viLength:
    'the Vietnamese text runs over 1.4x the English (32 characters on a button): shorten it',
}

function report(findings) {
  for (const f of findings)
    console.log(`${f.file}  ${f.key}: ${f.rules.join(', ')}\n    ${JSON.stringify(f.value)}`)
  const rules = [...new Set(findings.flatMap((f) => f.rules))]
  if (rules.length) {
    console.log('\nWhy:')
    for (const r of rules) console.log(`  ${r}: ${RULE_HELP[r]}`)
  }
}

function loadCatalog(dir) {
  const out = {}
  for (const name of readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .sort())
    out[name] = readJSON(readFileSync(join(dir, name), 'utf8'))
  return out
}

function allFindings(en, vi) {
  const dict = Object.assign({}, ...Object.values(en))
  const viAll = Object.assign({}, ...Object.values(vi))
  const findings = []
  for (const [name, d] of Object.entries(en))
    for (const [k, v] of Object.entries(d)) {
      const rules = [...checkValueV2(k, v, dict), ...checkVi(k, v, viAll[k])]
      if (rules.length) findings.push({ file: join(DICT_DIR, name), key: k, value: v, rules })
    }
  return findings
}

/** Count per namespace (first key segment) and rule. */
export function debtCounts(findings) {
  const out = {}
  for (const f of findings) {
    const ns = f.key.split('.')[0]
    out[ns] ??= {}
    for (const r of f.rules) out[ns][r] = (out[ns][r] || 0) + 1
  }
  const sorted = {}
  for (const ns of Object.keys(out).sort()) {
    sorted[ns] = {}
    for (const r of Object.keys(out[ns]).sort()) sorted[ns][r] = out[ns][r]
  }
  return sorted
}

/** Rises against the recorded debt (fail) and falls (lower the file). */
export function compareDebt(recorded, now) {
  const up = []
  const down = []
  for (const ns of new Set([...Object.keys(recorded), ...Object.keys(now)]))
    for (const r of new Set([...Object.keys(recorded[ns] || {}), ...Object.keys(now[ns] || {})])) {
      const a = recorded[ns]?.[r] || 0
      const b = now[ns]?.[r] || 0
      if (b > a) up.push(`${ns} ${r}: ${a} -> ${b}`)
      else if (b < a) down.push(`${ns} ${r}: ${a} -> ${b}`)
    }
  return { up, down }
}

/** The higher count of two debts, per namespace and rule. */
export function maxDebt(a, b) {
  const out = {}
  for (const ns of new Set([...Object.keys(a), ...Object.keys(b)])) {
    out[ns] = {}
    for (const r of new Set([...Object.keys(a[ns] || {}), ...Object.keys(b[ns] || {})]))
      out[ns][r] = Math.max(a[ns]?.[r] || 0, b[ns]?.[r] || 0)
  }
  return out
}

/** The dictionaries of `dir` as they are at `ref`. */
function catalogAt(ref, dir) {
  const files = execFileSync('git', ['ls-tree', '--name-only', ref, `${dir}/`], {
    encoding: 'utf8',
  })
    .split('\n')
    .filter((f) => f.endsWith('.json'))
  return Object.fromEntries(files.map((f) => [basename(f), baseDict(ref, f)]))
}

function main(argv) {
  if (argv[0] === '--file') {
    const d = readJSON(readFileSync(argv[1], 'utf8'))
    const findings = Object.entries(d).flatMap(([k, v]) => {
      const rules = checkValue(k, v)
      return rules.length ? [{ file: argv[1], key: k, value: v, rules }] : []
    })
    report(findings)
    return findings.length ? 1 : 0
  }
  const en = loadCatalog(DICT_DIR)
  const vi = loadCatalog(VI_DIR)
  if (argv[0] === '--update-debt') {
    const counts = debtCounts(allFindings(en, vi))
    writeFileSync(DEBT_FILE, JSON.stringify(counts, null, 2) + '\n')
    console.log(`check-copy: wrote ${DEBT_FILE}.`)
    return 0
  }
  const all = argv[0] === '--all'
  if (all) {
    const findings = allFindings(en, vi)
    report(findings)
    console.log(`\ncheck-copy: ${findings.length} string(s) to clean up.`)
    return 0
  }
  const base = argv[0] || 'origin/develop'
  if (/(^|\/)(main|master)$/.test(base)) {
    console.log(`check-copy: base is '${base}' (release merge); skipping.`)
    return 0
  }
  let mergeBase = null
  try {
    mergeBase = execFileSync('git', ['merge-base', base, 'HEAD'], { encoding: 'utf8' }).trim()
  } catch {
    if (process.env.CI) {
      console.error(`check-copy: base ref '${base}' not found (needs fetch-depth: 0).`)
      return 1
    }
    console.error(`check-copy: base ref '${base}' not found; skipping (not CI).`)
    return 0
  }
  const dict = Object.assign({}, ...Object.values(en))
  const viAll = Object.assign({}, ...Object.values(vi))
  const findings = []
  for (const [name, now] of Object.entries(en)) {
    const file = join(DICT_DIR, name)
    const before = baseDict(mergeBase, file)
    const viBefore = baseDict(mergeBase, join(VI_DIR, name))
    for (const [k, v] of Object.entries(now)) {
      if (before[k] === v && viBefore[k] === viAll[k]) continue
      const rules =
        before[k] === v
          ? checkVi(k, v, viAll[k])
          : [...checkValueV2(k, v, dict), ...checkVi(k, v, viAll[k])]
      if (rules.length) findings.push({ file, key: k, value: v, rules })
    }
  }
  report(findings)
  let rc = 0
  if (findings.length) {
    console.log(`\ncheck-copy: ${findings.length} added or changed string(s) break the copy rules.`)
    rc = 1
  } else console.log('check-copy: no added or changed string breaks the copy rules.')

  // The ratchet on old strings.
  let recorded = {}
  try {
    recorded = JSON.parse(readFileSync(DEBT_FILE, 'utf8'))
  } catch {
    recorded = {}
  }
  const now = debtCounts(allFindings(en, vi))
  const atBase = debtCounts(
    allFindings(catalogAt(mergeBase, DICT_DIR), catalogAt(mergeBase, VI_DIR))
  )
  const own = compareDebt(maxDebt(atBase, baseDict(mergeBase, DEBT_FILE)), now).up
  if (own.length) {
    console.log(`\ncheck-copy: this change raises the copy debt:\n  ${own.join('\n  ')}`)
    rc = 1
  }
  const { down } = compareDebt(recorded, now)
  const inherited = compareDebt(recorded, atBase).up
  if (inherited.length)
    console.log(
      `\ncheck-copy: note: develop is over the recorded copy debt (${DEBT_FILE}), not because of this change:\n  ${inherited.join('\n  ')}`
    )
  if (down.length)
    console.log(
      `\ncheck-copy: copy debt fell; keep the gain with node scripts/check-copy.mjs --update-debt:\n  ${down.join('\n  ')}`
    )
  return rc
}

if (import.meta.url === `file://${process.argv[1]}`) process.exit(main(process.argv.slice(2)))
