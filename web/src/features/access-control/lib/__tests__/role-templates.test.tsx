import { describe, expect, it } from 'vitest'
import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { I18nProvider } from '@/context/i18n-provider'
import { getDictionary } from '@/lib/i18n'
import { listedTemplates, useTemplateText } from '../role-templates'

const tpl = (id: string, offered?: boolean, group?: string) => ({
  id,
  name: `API ${id}`,
  description: `API text of ${id}`,
  offered,
  group,
})
const catalog = [
  tpl('security-analyst', true, 'first'),
  tpl('scan-operator', true, 'addon'),
  tpl('bounty-triager', false, 'retired'),
  tpl('ci-integrator', undefined, 'retired'),
]

function text(locale: string) {
  const wrapper = ({ children }: { children: ReactNode }) => (
    <I18nProvider locale={locale}>{children}</I18nProvider>
  )
  return renderHook(() => useTemplateText(), { wrapper }).result.current
}

describe('role templates in a form', () => {
  it('lists the offered templates only', () => {
    expect(listedTemplates(catalog).map((x) => x.id)).toEqual(['security-analyst', 'scan-operator'])
  })

  it('keeps a template the team already carries, and no other old one', () => {
    expect(listedTemplates(catalog, ['bounty-triager']).map((x) => x.id)).toEqual([
      'security-analyst',
      'scan-operator',
      'bounty-triager',
    ])
  })

  it('an answer without the field offers everything', () => {
    expect(listedTemplates([tpl('auditor')])).toHaveLength(1)
  })

  it('speaks the language of the reader', () => {
    expect(text('en')(catalog[0]).name).toBe('Security analyst')
    expect(text('vi')(catalog[0]).name).toBe('Chuyên viên bảo mật')
    expect(text('vi')(catalog[0]).description).not.toContain('API text')
  })

  it('a template the dictionary does not know keeps the words of the API', () => {
    expect(text('vi')(tpl('something-new', true, 'more'))).toMatchObject({
      name: 'API something-new',
      description: 'API text of something-new',
    })
  })

  it('says that a carried old template cannot be added again', () => {
    expect(text('en')(catalog[2])).toMatchObject({
      name: 'Bug-bounty triager',
      description: 'No longer offered. If you remove it, you cannot add it again.',
    })
  })

  it('every offered template has a name and a description', () => {
    const dict = JSON.stringify(getDictionary('en'))
    for (const id of [
      'security-analyst',
      'vulnerability-manager',
      'risk-approver',
      'external-tester',
      'appsec-engineer',
      'validation-engineer',
      'researcher',
      'executive',
      'program-lead',
      'auditor',
      'scan-operator',
    ]) {
      expect(dict).toContain(`roleTemplates.${id}.name`)
      expect(dict).toContain(`roleTemplates.${id}.description`)
    }
  })
})
