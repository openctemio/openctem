import { describe, expect, it } from 'vitest'
import { displayTitle, userTags } from '../finding-display'

const sca = (title: string) => displayTitle({ title, source: 'sca' })

describe('displayTitle', () => {
  it('drops a package prefix the title repeats', () => {
    expect(sca('django: Django SQL injection')).toBe('Django SQL injection')
    expect(sca('Django: Django: SQL Injection via crafted column aliases')).toBe(
      'Django: SQL Injection via crafted column aliases'
    )
    expect(sca('python-jinja2: jinja2 sandbox escape')).toBe('jinja2 sandbox escape')
  })
  it('never re-cases or reorders the words of the title', () => {
    // The drawer once read "Glibc ld.so … in libc6" while the list and the
    // page read the stored title: one helper, one text, for every view.
    expect(sca('libc6: glibc ld.so buffer overflow via GLIBC_TUNABLES')).toBe(
      'libc6: glibc ld.so buffer overflow via GLIBC_TUNABLES'
    )
    expect(sca('PyYAML: arbitrary command execution')).toBe('PyYAML: arbitrary command execution')
  })
  it('keeps a prefix that is another package', () => {
    expect(sca('express: "qs" prototype poisoning')).toBe('express: "qs" prototype poisoning')
    expect(sca('Plain title')).toBe('Plain title')
  })
  it('gives a list row and the full record the same text', () => {
    // A list row carries no package record; the full record does. Same title.
    const row = { title: 'libc6: glibc ld.so overflow', source: 'sca' as const }
    const full = { ...row, component: { name: 'libc6', version: '2.36', ecosystem: 'deb' } }
    expect(displayTitle(row)).toBe(displayTitle(full))
  })
  it('names a secret by its kind and file', () => {
    expect(
      displayTitle({
        title:
          'Detected a Generic API Key, potentially exposing access to various services and sensitive operations.',
        source: 'secret',
        filePath: 'app/settings.py',
      })
    ).toBe('Generic API Key in app/settings.py')
  })
  it('uses the SAST message instead of a rule slug', () => {
    expect(
      displayTitle({
        title: 'Flask Request To Sink',
        ruleName: 'Flask Request To Sink',
        source: 'sast',
        message: 'Request data reaches a command or a query. More text.',
      })
    ).toBe('Request data reaches a command or a query')
  })
})

describe('userTags', () => {
  it('drops the scanner artefacts', () => {
    expect(
      userTags({
        tags: ['trivy', 'app/requirements.txt', 'secret', 'payments', 'pci'],
        toolName: 'trivy',
        filePath: 'app/requirements.txt',
        source: 'sca',
      })
    ).toEqual(['payments', 'pci'])
  })
})
