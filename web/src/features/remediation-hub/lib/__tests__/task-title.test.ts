/**
 * UX-384: the suggested task title says the query's conditions in the
 * reader's language with the fields' display labels, never an internal field
 * name (`is_in_kev`) and never mostly English in Vietnamese.
 */
import { describe, expect, it } from 'vitest'
import { getDictionary, translate } from '@/lib/i18n'
import type { QueryChip } from '@/features/query/api/query-api'
import { describedWithLabels, taskTitleFromQuery, type TitleLabels } from '../task-title'

function translator(locale: string) {
  const dict = getDictionary(locale)
  return (key: string, fallback?: string, vars?: Record<string, string | number>) =>
    translate(dict, key, fallback, vars)
}

/** The filter chips' words, as `useFilterLabels` gives them. */
function labels(locale: string): TitleLabels {
  const t = translator(locale)
  return {
    opLabel: (op, field) =>
      t(`findings.filter.op.${field.type === 'number' ? 'number' : 'text'}.${op}`, op),
    valueLabel: (field, value) => {
      if (field.type === 'boolean') return value === 'true' ? t('common.yes') : t('common.no')
      if (field.name === 'severity') return t(`severity.${value}`, value)
      if (field.name === 'status') return t(`findings.status.${value}`, value)
      return value
    },
  }
}

const cond = (field: string, op: string, values: unknown[]): QueryChip => ({
  kind: 'condition',
  field,
  op,
  values,
  text: '',
})

const KEV_QUERY = {
  advanced: false,
  chips: [
    cond('severity', 'in', ['critical']),
    cond('is_in_kev', 'eq', [true]),
    cond('status', 'in', ['confirmed']),
  ],
}

describe('taskTitleFromQuery', () => {
  it('uses the display labels in English: no internal field name', () => {
    const title = taskTitleFromQuery(KEV_QUERY, translator('en'), 'en', labels('en'))
    expect(title).toBe(
      'Fix findings where severity is Critical, known exploited (KEV) is Yes, and status is Confirmed'
    )
    expect(title).not.toContain('is_in_kev')
  })

  it('is Vietnamese in Vietnamese: no English sentence, no internal field name', () => {
    const title = taskTitleFromQuery(KEV_QUERY, translator('vi'), 'vi', labels('vi')) ?? ''
    expect(title).toBe(
      'Khắc phục phát hiện có mức độ nghiêm trọng là Nghiêm trọng, bị khai thác đã biết (KEV) là Có và trạng thái là Đã xác nhận'
    )
    expect(title).toContain('bị khai thác đã biết (KEV)')
    expect(title).not.toMatch(/is_in_kev|findings where| is | and /)
  })

  it('says several values as a choice and keeps an acronym label as it is', () => {
    const title = taskTitleFromQuery(
      {
        advanced: false,
        chips: [cond('severity', 'in', ['critical', 'high']), cond('cvss_score', 'gte', [7])],
      },
      translator('en'),
      'en',
      labels('en')
    )
    expect(title).toBe('Fix findings where severity is Critical or High and CVSS score ≥ 7')
  })

  it('says a text search in words', () => {
    const title = taskTitleFromQuery(
      { advanced: false, chips: [{ kind: 'text', values: ['log4j'], text: 'log4j' }] },
      translator('en'),
      'en',
      labels('en')
    )
    expect(title).toBe('Fix findings where the text contains "log4j"')
  })

  it('spells out a field that has no label instead of showing its path', () => {
    const title = taskTitleFromQuery(
      { advanced: false, chips: [cond('some_new.field_name', 'eq', ['x1'])] },
      translator('en'),
      'en',
      labels('en')
    )
    expect(title).toBe('Fix findings where some new field name is x1')
  })

  it('has no sentence for a query chips cannot show', () => {
    const t = translator('en')
    expect(taskTitleFromQuery({ advanced: true, chips: [] }, t, 'en', labels('en'))).toBeNull()
    expect(taskTitleFromQuery({ advanced: false, chips: [] }, t, 'en', labels('en'))).toBeNull()
    expect(
      taskTitleFromQuery(
        { advanced: false, chips: [{ kind: 'advanced', text: 'a or b' }] },
        t,
        'en',
        labels('en')
      )
    ).toBeNull()
  })
})

describe('describedWithLabels', () => {
  const t = translator('en')
  const paths = ['severity', 'is_in_kev', 'asset.type', 'status']

  it('replaces field names with their labels, not plain words or quoted values', () => {
    expect(
      describedWithLabels(
        'findings where severity is critical or is_in_kev is true or title contains "is_in_kev"',
        paths,
        t
      )
    ).toBe(
      'findings where severity is critical or known exploited (KEV) is true or title contains "is_in_kev"'
    )
  })

  it('leaves a description without field names alone', () => {
    expect(describedWithLabels('critical findings', paths, t)).toBe('critical findings')
  })
})
