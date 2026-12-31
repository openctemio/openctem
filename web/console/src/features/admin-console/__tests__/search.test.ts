import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'
import { foldDiacritics } from '@/lib/utils'
import { searchConsole } from '../lib/console-search'
import type { AdminIdentity } from '../types'

const owner: AdminIdentity = {
  id: 'a',
  email: 'a@example.com',
  name: 'A',
  role: 'readonly',
  max_role: 'super_admin',
}
const viewer: AdminIdentity = { ...owner, max_role: 'readonly' }

const t = (dict: Record<string, string>) => (key: string, fallback?: string) =>
  dict[key] ?? fallback ?? key
const VI = t(vi as Record<string, string>)
const EN = t(en as Record<string, string>)

/** The hrefs that share the best score: what a person sees first. */
function top(tr: typeof VI, query: string, admin = owner): string[] {
  const hits = searchConsole(admin, tr, query)
  return hits.filter((h) => h.score === hits[0].score).map((h) => h.href)
}

/** Query, and the places that answer it (any of them among the first). */
const VIETNAMESE: [string, ...string[]][] = [
  ['thư', '/system/email'],
  ['email', '/system/email'],
  ['sao lưu', '/health#backup', '/health?backup=command#backup'],
  ['lỗ hổng', '/system/vulnerability-data'],
  ['cve', '/system/vulnerability-data'],
  ['chứng chỉ', '/system/keys-and-trust'],
  ['mật khẩu', '/users', '/system/admin-sign-in'],
  ['proxy', '/system/outbound-connections'],
  ['cảnh báo', '/system/alerts'],
  ['canh bao', '/system/alerts'],
  ['cập nhật', '/system/software-updates'],
  ['ổ đĩa', '/health#storage'],
  ['xác thực hai bước', '/system/two-factor'],
  ['hai lớp', '/system/two-factor'],
  ['khóa bảo mật', '/security/keys'],
  ['tạo tổ chức', '/organizations?new=1'],
  ['giới hạn', '/system/limits'],
  ['dữ liệu lỗ hổng', '/system/vulnerability-data'],
  ['đăng nhập', '/system/admin-sign-in', '/system/social-login'],
  ['cảm biến', '/sensors', '/sensors?add=1'],
  ['sensor', '/sensors', '/sensors?add=1'],
]

const ENGLISH: [string, ...string[]][] = [
  ['cve', '/system/vulnerability-data'],
  ['smtp server', '/system/email#platform-email'],
  ['delete organization', '/organizations'],
  ['relay', '/system/email#organization-mail-servers'],
]

describe('console search words', () => {
  it.each(VIETNAMESE)('"%s" finds its place', (query, ...places) => {
    expect(top(VI, query).some((h) => places.includes(h))).toBe(true)
  })

  it.each(VIETNAMESE)('"%s" without marks finds it too', (query, ...places) => {
    const hits = searchConsole(owner, VI, foldDiacritics(query)).map((h) => h.href)
    expect(places.some((p) => hits.includes(p))).toBe(true)
  })

  it.each(ENGLISH)('"%s" finds its place in English', (query, ...places) => {
    expect(top(EN, query).some((h) => places.includes(h))).toBe(true)
  })

  it('a search with marks finds only words with those marks', () => {
    const hits = searchConsole(owner, VI, 'lỗ hổng').map((h) => h.href)
    expect(hits).not.toContain('/system/leaked-credentials')
  })

  it('lists an action only for a role that can reach or unlock it', () => {
    const owners = searchConsole(owner, VI, 'tạo tổ chức').map((h) => h.href)
    const viewers = searchConsole(viewer, VI, 'tạo tổ chức').map((h) => h.href)
    expect(owners).toContain('/organizations?new=1')
    expect(viewers).not.toContain('/organizations?new=1')
    expect(searchConsole(viewer, VI, 'cảm biến').map((h) => h.href)).not.toContain(
      '/sensors?add=1'
    )
  })

  it('leaves the fields of a page the role may not open out', () => {
    const hits = searchConsole(viewer, EN, 'smtp').map((h) => h.href)
    const pages = searchConsole(viewer, EN, 'administrator sign-in').map((h) => h.href)
    expect(hits).toContain('/system/email#platform-email')
    expect(pages).not.toContain('/system/admin-sign-in')
  })
})
