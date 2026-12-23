import { describe, expect, it } from 'vitest'
import { translate, type Dictionary } from '@/lib/i18n'
import { en, vi } from '@/lib/i18n/dictionaries'
import {
  hasServerText,
  isServerMessage,
  messageOf,
  serverText,
  type Translate,
} from '@/lib/server-text'

function tr(dict: Dictionary, locale: string): Translate {
  return (key, fallback, vars) => translate(dict, key, fallback, vars, locale)
}

const dict: Dictionary = {
  'serverText.team.added.title': 'Added to team {team}',
  'serverText.team.added.body':
    '{count, plural, one {# seat} other {# seats}} as {role}, due {due_at}',
  'serverText.reason.held': 'held by {who}',
  'serverText.wrap.body': 'Because {reason}.',
  'serverText.digest.body': '{lines}',
  'serverText.changes': '{lines}',
  'serverText.loosened.body': '{who} changed the security settings: {what}.',
  'serverText.change.mfa_off': 'two-factor no longer required',
  'serverText.change.stepup_looser': 're-verification asked less often',
  'serverText.dashed.body': '- {count} new exposures',
  'org.role.admin': 'Admin',
  'assetCoverage.capability.capture.screenshot': 'Screenshots',
}
const t = tr(dict, 'en')

describe('serverText', () => {
  it('renders a code with counts, enums and times', () => {
    const m = {
      code: 'team.added',
      params: { team: 'Blue', count: 1200, role: 'admin', due_at: '2026-11-26T05:00:00Z' },
    }
    expect(serverText(t, 'en', m, 'fallback', 'title')).toBe('Added to team Blue')
    const body = serverText(t, 'en', m, 'fallback', 'body')
    expect(body).toMatch(/^1,200 seats as Admin, due Nov 26, 2026/)
  })

  it('falls back to the server text for no message, an unknown code, part or nested code', () => {
    expect(serverText(t, 'en', undefined, 'English')).toBe('English')
    expect(serverText(t, 'en', { code: 'not.known' }, 'English', 'title')).toBe('English')
    expect(serverText(t, 'en', { code: 'reason.held' }, 'English', 'title')).toBe('English')
    expect(
      serverText(
        t,
        'en',
        { code: 'wrap', params: { reason: { code: 'reason.nope' } } },
        'English',
        'body'
      )
    ).toBe('English')
    expect(serverText(t, 'en', { code: 'Bad Code' }, 'English')).toBe('English')
  })

  it('renders nested messages and digest lines', () => {
    const nested = {
      code: 'wrap',
      params: { reason: { code: 'reason.held', params: { who: 'Ann' } } },
    }
    expect(serverText(t, 'en', nested, 'x', 'body')).toBe('Because held by Ann.')
    const digest = {
      code: 'digest',
      params: { lines: [nested, { code: 'reason.held', params: { who: 'Bo' } }] },
    }
    expect(serverText(t, 'en', digest, 'x', 'body')).toBe('- Because held by Ann.\n- held by Bo')
    const badLine = { code: 'digest', params: { lines: [nested, 'text'] } }
    expect(serverText(t, 'en', badLine, 'x', 'body')).toBe('x')
  })

  // UX-378: a list that is a value inside a sentence. One change reads on
  // with no list dash in the middle of the sentence; several are a list.
  it('writes one nested line as part of the sentence, several as a list', () => {
    const notice = (codes: string[]) => ({
      code: 'loosened',
      params: {
        who: 'Ann',
        what: { code: 'changes', params: { lines: codes.map((code) => ({ code })) } },
      },
    })
    expect(serverText(t, 'en', notice(['change.stepup_looser']), 'x', 'body')).toBe(
      'Ann changed the security settings: re-verification asked less often.'
    )
    expect(
      serverText(t, 'en', notice(['change.stepup_looser', 'change.mfa_off']), 'x', 'body')
    ).toBe(
      'Ann changed the security settings:\n- re-verification asked less often\n- two-factor no longer required.'
    )
  })

  // UX-014 / UX-363: a digest line written as "- ..." is dashed once, and a
  // value with line breaks keeps them (no return marks).
  it('dashes a digest line once and keeps the line breaks of a value', () => {
    const digest = {
      code: 'digest',
      params: { lines: [{ code: 'dashed', params: { count: 4 } }] },
    }
    expect(serverText(t, 'en', digest, 'x', 'body')).toBe('- 4 new exposures')
    const m = {
      code: 'reason.held',
      params: { who: 'Manual finding zebra\n\nCreated in the pass' },
    }
    const shown = serverText(t, 'en', m, 'x')
    expect(shown).toBe('held by Manual finding zebra\nCreated in the pass')
    expect(shown).not.toContain('⏎')
  })

  it('keeps values as literal text: no placeholder or plural injection, controls made visible', () => {
    const m = {
      code: 'team.added',
      params: { team: '{count} {role} ‮evil', count: 2, role: 'admin' },
    }
    expect(serverText(t, 'en', m, 'x', 'title')).toBe('Added to team {count} {role} \\u{202E}evil')
    const plural = { code: 'reason.held', params: { who: '{n, plural, one {a} other {b}}' } }
    expect(serverText(t, 'en', plural, 'x')).toBe('held by {n, plural, one {a} other {b}}')
  })

  it('words a capability key and caps a long value', () => {
    const m = { code: 'reason.held', params: { who: 'x'.repeat(900) } }
    expect(serverText(t, 'en', m, 'f').length).toBeLessThan(520)
    const cap = { code: 'reason.held', params: { capability: 'capture.screenshot', who: 'A' } }
    expect(serverText(t, 'en', cap, 'f')).toBe('held by A')
  })

  it('joins a list of messages and words prefixed enums', () => {
    const d: Dictionary = {
      ...dict,
      'serverText.f.x': 'exposure',
      'serverText.f.y': 'criticality',
      'serverText.changed': 'Changed {fields} from {old_severity}',
      'severity.high': 'High',
    }
    const tt = tr(d, 'en')
    const m = {
      code: 'changed',
      params: { fields: [{ code: 'f.x' }, { code: 'f.y' }], old_severity: 'high' },
    }
    expect(serverText(tt, 'en', m, 'x')).toBe('Changed exposure, criticality from High')
    const bad = {
      code: 'changed',
      params: { fields: [{ code: 'f.x' }, 'raw'], old_severity: 'high' },
    }
    expect(serverText(tt, 'en', bad, 'x')).toBe('x')
  })

  it('recognises messages and payload fields', () => {
    expect(isServerMessage({ code: 'a.b' })).toBe(true)
    expect(isServerMessage({ code: 'A' })).toBe(false)
    expect(isServerMessage(['a'])).toBe(false)
    expect(messageOf('a.b', { n: 1 })).toEqual({ code: 'a.b', params: { n: 1 } })
    expect(messageOf('a.b', [1])).toEqual({ code: 'a.b', params: undefined })
    expect(messageOf('', {})).toBeUndefined()
    expect(hasServerText(t, 'en', { code: 'team.added' }, 'title')).toBe(true)
    expect(hasServerText(t, 'en', { code: 'team.added' })).toBe(false)
  })
})

describe('serverText catalog', () => {
  const keys = (d: Dictionary) => Object.keys(d).filter((k) => k.startsWith('serverText.'))

  it('has the same keys in en and vi', () => {
    expect(keys(vi).sort()).toEqual(keys(en).sort())
  })

  it('keeps the same placeholders in en and vi', () => {
    // Plural branch texts ("one {# asset}") are words, not placeholders.
    const PLURAL = /\{(\w+),\s*plural,((?:\s*(?:=\d+|\w+)\s*\{[^{}]*\})+)\s*\}/g
    const names = (s: string) =>
      [...new Set([...s.replace(PLURAL, '{$1}').matchAll(/\{(\w+)\}/g)].map((m) => m[1]))].sort()
    for (const k of keys(en)) expect([k, names(vi[k])]).toEqual([k, names(en[k])])
  })

  it('renders a coverage notice in Vietnamese without raw keys', () => {
    const m = {
      code: 'coverage.readiness',
      params: {
        capability: 'capture.screenshot',
        count: 3,
        readiness: { code: 'coverage.readiness.feature_off' },
        action: { code: 'coverage.action.feature_off' },
      },
    }
    const body = serverText(tr(vi, 'vi'), 'vi', m, 'English', 'body')
    expect(body).not.toBe('English')
    expect(body).not.toContain('capture.screenshot')
    expect(body).toContain('3 tài sản')
  })

  // UX-387: the word between a finding's title and its target is the
  // reader's, not the server's English "on".
  it("joins a finding's title and target in the reader's language", () => {
    const finding = {
      code: 'finding.display_title',
      params: { title: 'SQL injection', target: 'app.example.com:443' },
    }
    const decided = {
      code: 'finding.approval.decided',
      params: {
        subject: { code: 'finding.approval.subject.false_positive' },
        outcome: { code: 'finding.approval.outcome.rejected' },
        finding,
      },
    }
    const english = 'SQL injection on app.example.com:443'
    expect(serverText(tr(vi, 'vi'), 'vi', decided, english, 'body')).toBe(
      'SQL injection trên app.example.com:443'
    )
    expect(serverText(tr(en, 'en'), 'en', decided, 'fallback', 'body')).toBe(english)
    const asked = {
      code: 'finding.approval.requested',
      params: {
        status: { code: 'finding.approval.subject.false_positive' },
        finding_prefix: { code: 'finding.approval.part.finding', params: { finding } },
        expiry: '',
        deadline: '',
      },
    }
    const body = serverText(tr(vi, 'vi'), 'vi', asked, 'English', 'body')
    expect(body).toContain('SQL injection trên app.example.com:443: ')
    expect(body).not.toContain(' on ')
    // A notice stored before the change carries the whole line as one value.
    const old = { ...decided, params: { ...decided.params, finding: english } }
    expect(serverText(tr(vi, 'vi'), 'vi', old, 'x', 'body')).toBe(english)
  })

  // UX-386: an approved group counts what was approved and names the rest.
  it('counts the findings a group approval was given to, and those left out', () => {
    const approved = (left: number, skipped: number) => ({
      code: 'finding.approval.batch_approved',
      params: {
        subject: { code: 'finding.approval.subject.false_positive' },
        count: 2,
        left_out: left ? { code: 'finding.approval.part.left_out', params: { count: left } } : '',
        skipped: skipped
          ? { code: 'finding.approval.part.skipped', params: { count: skipped } }
          : '',
      },
    })
    const enT = tr(en, 'en')
    const viT = tr(vi, 'vi')
    expect(serverText(enT, 'en', approved(1, 0), 'x', 'title')).toBe(
      'Your false positive group request was approved'
    )
    expect(serverText(enT, 'en', approved(1, 0), 'x', 'body')).toBe(
      '2 findings approved, 1 left out'
    )
    expect(serverText(enT, 'en', approved(0, 0), 'x', 'body')).toBe('2 findings approved')
    expect(serverText(enT, 'en', approved(1, 1), 'x', 'body')).toBe(
      '2 findings approved, 1 left out, 1 skipped because it had already changed'
    )
    expect(serverText(viT, 'vi', approved(1, 0), 'x', 'body')).toBe(
      'Đã phê duyệt 2 phát hiện, 1 phát hiện bị bỏ ra khỏi nhóm'
    )
    expect(serverText(viT, 'vi', approved(1, 0), 'x', 'title')).not.toBe('x')
  })
})

describe('integration destination notice', () => {
  const m = {
    code: 'integration.destination.changed',
    params: { who: 'Ann', integration: 'Ops alerts', host: 'hooks.example.com' },
  }
  const noHost = {
    code: 'integration.destination.added_nohost',
    params: { who: 'Ann', integration: 'Chat' },
  }

  it('names who, the integration and the host in English and Vietnamese', () => {
    expect(serverText(tr(en, 'en'), 'en', m, 'fallback', 'body')).toBe(
      'Ann changed where Ops alerts sends data: hooks.example.com'
    )
    const vn = serverText(tr(vi, 'vi'), 'vi', m, 'fallback', 'body')
    expect(vn).toContain('Ann')
    expect(vn).toContain('hooks.example.com')
    expect(vn).not.toBe('fallback')
  })

  it('has a form without a host', () => {
    expect(serverText(tr(en, 'en'), 'en', noHost, 'fallback', 'body')).toBe('Ann added Chat.')
    expect(serverText(tr(vi, 'vi'), 'vi', noHost, 'fallback', 'title')).not.toBe('fallback')
  })

  it('renders a digest of several integrations, one line each, and how many more', () => {
    const line = (id: string, name: string, host?: string, added?: boolean) => ({
      code: `integration.destination.line.${added ? 'added' : 'changed'}${host ? '' : '_nohost'}`,
      params: { integration_id: id, integration: name, ...(host ? { host } : {}) },
    })
    const digest = {
      code: 'integration.destination.digest_more',
      params: {
        who: 'Ann',
        more: 5,
        more_ids: 'a,b,c,d,e',
        lines: [
          line('1', 'Alerts', 'a.example.com'),
          line('2', 'Chat'),
          line('3', 'SIEM', 's.example.com', true),
        ],
      },
    }
    const body = serverText(tr(en, 'en'), 'en', digest, 'fallback', 'body')
    expect(body).toBe(
      'Ann changed where these send data:\n- Alerts: a.example.com\n- Chat\n- SIEM (added): s.example.com\nand 5 more'
    )
    const vn = serverText(tr(vi, 'vi'), 'vi', digest, 'fallback', 'body')
    expect(vn).toContain('Alerts: a.example.com')
    expect(vn).toContain('5')
    expect(vn).not.toBe('fallback')
    expect(serverText(tr(en, 'en'), 'en', digest, 'fallback', 'title')).toBe('Destinations changed')
  })
})
