/**
 * Choice values in the suggestion list carry their plain words (UX-369):
 * after `state=` the row reads "dispositioned  Dismissed", not a bare token
 * tagged "value".
 */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SuggestionList } from '../components/suggestion-list'
import { contextAt, localValues } from '../lib/complete'
import { valueLabel } from '../lib/value-label'
import { en } from '@/lib/i18n/dictionaries/en'
import { vi as viDict } from '@/lib/i18n/dictionaries/vi'

const tOf =
  (dict: Record<string, string>) =>
  (key: string, fallback?: string): string =>
    dict[key] ?? fallback ?? key

const state = {
  path: 'state',
  type: 'enum',
  operators: ['='],
  enum: ['open', 'fixed', 'dispositioned', 'closed', 'all'],
}
const status = {
  path: 'status',
  type: 'enum',
  operators: ['=', 'in'],
  enum: ['new', 'in_progress', 'fix_applied', 'false_positive', 'in_review', 'accepted'],
}

describe('valueLabel', () => {
  const t = tOf(en as Record<string, string>)
  it('uses the words the lists and badges already use', () => {
    expect(valueLabel(t, 'en', 'findings', 'state', 'dispositioned')).toBe('Dismissed')
    expect(valueLabel(t, 'en', 'findings', 'status', 'in_progress')).toBe('In progress')
    expect(valueLabel(t, 'en', 'findings', 'status', 'accepted')).toBe('Risk accepted')
  })
  it('adds nothing when the token already reads as its label', () => {
    expect(valueLabel(t, 'en', 'findings', 'state', 'open')).toBeUndefined()
    expect(valueLabel(t, 'en', 'findings', 'severity', 'critical')).toBeUndefined()
  })
  it('spells out an English token with no label of its own', () => {
    expect(valueLabel(t, 'en', 'findings', 'verification_state', 'not_reproduced')).toBe(
      'Not reproduced'
    )
  })
  it('in Vietnamese shows the Vietnamese words, never a spelled-out English token', () => {
    const tv = tOf(viDict as Record<string, string>)
    expect(valueLabel(tv, 'vi', 'findings', 'status', 'in_progress')).toBe(
      (viDict as Record<string, string>)['findings.status.in_progress']
    )
    expect(valueLabel(tv, 'vi', 'findings', 'verification_state', 'not_reproduced')).toBeUndefined()
  })
  it('labels no free value', () => {
    expect(valueLabel(t, 'en', 'findings', 'status', 'a b"c')).toBeUndefined()
  })
})

describe('SuggestionList choice values', () => {
  it('shows each jargon token with its plain words', () => {
    const text = 'state='
    const options = localValues(state as never, contextAt(text, text.length)) ?? []
    render(
      <SuggestionList id="s" entity="findings" options={options} active={0} onPick={() => {}} />
    )
    const row = screen.getByRole('option', { name: /dispositioned/ })
    expect(row).toHaveTextContent('Dismissed')
    // What is typed stays the token.
    expect(options.find((o) => o.label === 'dispositioned')?.insert).toBe('dispositioned')
  })

  it('labels every workflow status that is written with an underscore', () => {
    const text = 'status='
    const options = localValues(status as never, contextAt(text, text.length)) ?? []
    render(
      <SuggestionList id="s" entity="findings" options={options} active={0} onPick={() => {}} />
    )
    for (const [token, label] of [
      ['in_progress', 'In progress'],
      ['fix_applied', 'Fix applied'],
      ['false_positive', 'False positive'],
      ['in_review', 'In review'],
    ]) {
      expect(screen.getByRole('option', { name: new RegExp(token) })).toHaveTextContent(label)
    }
  })
})
