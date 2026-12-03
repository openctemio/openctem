import { describe, expect, it } from 'vitest'
import { titleWithoutCve } from '../finding-title'

describe('titleWithoutCve', () => {
  it('drops a leading "CVE in" so the product leads', () => {
    expect(titleWithoutCve('CVE-2026-109618 in jackson-databind 2.9.10', 'CVE-2026-109618')).toBe(
      'jackson-databind 2.9.10'
    )
  })

  it('matches the id case-insensitively and accepts other connectors', () => {
    expect(titleWithoutCve('cve-2020-11023 affecting jquery', 'CVE-2020-11023')).toBe('jquery')
    expect(titleWithoutCve('CVE-2020-11023: jquery', 'CVE-2020-11023')).toBe('jquery')
    expect(titleWithoutCve('CVE-2020-11023 - jquery', 'CVE-2020-11023')).toBe('jquery')
  })

  it('keeps a title whose CVE is a different one', () => {
    const t = 'CVE-2026-1111 in nginx'
    expect(titleWithoutCve(t, 'CVE-2026-2222')).toBe(t)
  })

  it('keeps a title that is only the id, or holds it elsewhere', () => {
    expect(titleWithoutCve('CVE-2026-1111', 'CVE-2026-1111')).toBe('CVE-2026-1111')
    expect(titleWithoutCve('CVE-2026-1111 in', 'CVE-2026-1111')).toBe('CVE-2026-1111 in')
    expect(titleWithoutCve('nginx overflow (CVE-2026-1111)', 'CVE-2026-1111')).toBe(
      'nginx overflow (CVE-2026-1111)'
    )
    expect(titleWithoutCve('CVE-2026-11112 in nginx', 'CVE-2026-1111')).toBe(
      'CVE-2026-11112 in nginx'
    )
  })

  it('keeps the title when there is no valid CVE (the chip would not show it)', () => {
    expect(titleWithoutCve('CVE-2026-1111 in nginx', null)).toBe('CVE-2026-1111 in nginx')
    expect(titleWithoutCve('CVE-2026-1111 in nginx', 'rule-1')).toBe('CVE-2026-1111 in nginx')
    expect(titleWithoutCve(undefined, 'CVE-2026-1111')).toBe('')
  })
})
