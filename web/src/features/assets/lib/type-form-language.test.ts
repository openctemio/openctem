/**
 * The Add asset form reads in the console language (UX-373): with Vietnamese
 * chosen its labels (Name, Description, Labels), the "Not known" choice, the
 * list placeholder and every type name were English.
 */
import { describe, expect, it } from 'vitest'
import { translate, type Dictionary } from '@/lib/i18n'
import { en, vi } from '@/lib/i18n/dictionaries'
import { typeLabel, type TypeView } from '@/features/asset-types/lib/type-view'
import { ASSET_TYPE_ALIASES, ASSET_TYPE_CLASSES } from '@/features/asset-types/registry.generated'
import { formFieldsForType } from './type-form'

const tr = (dict: Dictionary, locale: string) => (key: string, fallback?: string) =>
  translate(dict, key, fallback, undefined, locale)
const tVi = tr(vi as Dictionary, 'vi')

const host: TypeView = {
  type: 'host',
  name: 'host',
  label: 'Host',
  plural: 'Hosts',
  attributes: [
    { key: 'os_family', kind: 'enum', values: ['linux', 'windows'], facet: true },
    { key: 'ip_addresses', kind: 'list', facet: false },
    { key: 'is_virtual', kind: 'bool', facet: true },
  ],
  columns: [],
  facets: [],
  scannable: true,
}

describe('the asset form in Vietnamese', () => {
  it('translates the common labels, the unknown choice and the placeholders', () => {
    const fields = formFieldsForType(host, 'vi', tVi)
    const by = Object.fromEntries(fields.map((f) => [f.name, f]))
    expect(by.name.label).toBe('Tên')
    expect(by.description.label).toBe('Mô tả')
    expect(by.tags.label).toBe('Nhãn')
    expect(by.tags.placeholder).toBe('Ví dụ: production, web')
    expect(by.os_family.placeholder).toBe('Chưa rõ')
    expect(by.is_virtual.placeholder).toBe('Chưa rõ')
    expect(by.is_virtual.options?.map((o) => o.label)).toEqual(['Có', 'Không'])
    expect(by.ip_addresses.placeholder).toBe('Các giá trị cách nhau bằng dấu phẩy')
    // Nothing the form builder writes itself is left in English.
    const english = new Set(
      formFieldsForType(host, 'en', tr(en as Dictionary, 'en')).flatMap((f) => [
        f.label,
        f.placeholder,
      ])
    )
    for (const f of fields.filter((x) => ['name', 'description', 'tags'].includes(x.name))) {
      expect(english.has(f.label), `${f.name} label "${f.label}" is English`).toBe(false)
    }
  })

  it('keeps English labels without a translator', () => {
    const by = Object.fromEntries(formFieldsForType(host).map((f) => [f.name, f]))
    expect(by.name.label).toBe('Name')
    expect(by.os_family.placeholder).toBe('Not known')
  })
})

describe('typeLabel', () => {
  it('names a type in the console language and keeps an unknown one as served', () => {
    expect(typeLabel(tVi, { type: 'domain', name: 'domain', label: 'Domain' }, 'vi')).toBe(
      'Tên miền'
    )
    expect(typeLabel(tVi, { type: 'ip_address', label: 'IP Address' }, 'vi')).toBe('Địa chỉ IP')
    expect(
      typeLabel(tVi, { type: 'x_custom', name: 'x_custom', label: 'Custom thing' }, 'vi')
    ).toBe('Custom thing')
    // English keeps the registry's own label.
    expect(typeLabel(tVi, { type: 'ip_address', label: 'IP Address' }, 'en')).toBe('IP Address')
    // An alias without its registry name is not named after its core type.
    expect(typeLabel(tVi, { type: 'service', subType: 'http', label: 'HTTP service' }, 'vi')).toBe(
      'HTTP service'
    )
  })

  it('has a name in both languages for every type and alias of the registry', () => {
    const names = [...Object.keys(ASSET_TYPE_CLASSES), ...Object.keys(ASSET_TYPE_ALIASES)]
    expect(names.length).toBeGreaterThan(30)
    const missing = names.flatMap((name) =>
      [
        ['en', en],
        ['vi', vi],
      ]
        .filter(([, dict]) => !(dict as Dictionary)[`assets.typeLabel.${name}`])
        .map(([lang]) => `${lang}: assets.typeLabel.${name}`)
    )
    expect(missing).toEqual([])
  })
})
