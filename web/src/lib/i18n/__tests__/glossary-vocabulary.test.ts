import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

/**
 * Glossary vocabulary guard (glossary: server/docs/glossary.md).
 *
 * One concept has one name in the console text. This fails on a retired word in
 * any en or vi dictionary value and names the term to use. To allow a hit, add
 * the key to the rule's allowKeys with the reason (an external product's own
 * word, for example); do not weaken a pattern.
 */

const DICT = join(__dirname, '..', 'dictionaries')

// Palette search words are typed, never shown, so they carry the older words too.
const TYPED = 'search words a person types to find the page, never shown'

type Lang = 'en' | 'vi'
interface Rule {
  lang: Lang
  pattern: RegExp
  use: string
  allowKeys: { key: string; why: string }[]
  /** Key prefixes where the word is another product's own term. */
  allowPrefixes?: { prefix: string; why: string }[]
  /** One sample the pattern must catch and one it must spare (self-test). */
  catches: string
  spares: string
}

const RULES: Rule[] = [
  {
    lang: 'en',
    pattern: /AI (assistants?|access) (\(MCP\)|settings)/i,
    use: 'the page name: Outside AI apps (MCP)',
    allowKeys: [],
    catches: 'Review it in Settings, AI assistants (MCP).',
    spares: 'Review it in Settings, Outside AI apps (MCP).',
  },
  {
    lang: 'vi',
    pattern: /trợ lý AI \(MCP\)|cài đặt trợ lý AI/i,
    use: 'the page name: Ứng dụng AI bên ngoài (MCP)',
    allowKeys: [],
    catches: 'Hãy xem xét trong cài đặt trợ lý AI.',
    spares: 'Hãy xem xét trong Cài đặt, Ứng dụng AI bên ngoài (MCP).',
  },
  {
    lang: 'en',
    pattern: /\btenants?\b/i,
    use: 'organization',
    allowKeys: [
      {
        key: 'scans.credentials.field.tenantId',
        why: 'the Azure credential field is named Tenant ID by Microsoft',
      },
      {
        key: 'admin.identityProvidersPanel.directoryTenantId',
        why: 'the Azure/Entra field is named Directory (Tenant) ID',
      },
      {
        key: 'settings.ssoSetup.directoryId',
        why: 'the Azure/Entra field is named Directory (tenant) ID',
      },
      {
        key: 'admin.internalZones.recommend',
        why: 'multi-tenant is the deployment model of a public cloud, not our organization',
      },
      {
        key: 'scans.ci.refusal.legacy_audienceFix',
        why: 'quotes the literal audience string openctem:tenant:<id> that old CI snippets send',
      },
      { key: 'admin.nav.organizations.words', why: TYPED },
    ],
    catches: 'Track a new group for this tenant.',
    spares: 'Track a new group for this organization.',
  },
  {
    lang: 'en',
    pattern: /\borganis(e|ation)/i,
    use: 'the American spelling: organization, organize',
    allowKeys: [],
    catches: 'Tied to your organisation',
    spares: 'Tied to your organization',
  },
  {
    lang: 'en',
    pattern: /\bworkspaces?\b/i,
    use: 'organization',
    allowKeys: [
      {
        key: 'admin.identityProvidersPanel.workspaceDomain',
        why: 'the Google Workspace domain field',
      },
      { key: 'admin.orgSignIn.onDesc', why: 'names the Google Workspace identity provider' },
      { key: 'settings.ssoSetup.review.domain', why: 'the Google Workspace domain' },
      { key: 'settings.ssoSetup.row.add', why: 'names the Google Workspace identity provider' },
      { key: 'admin.ssoSetup.hint.oidc', why: 'names the Google Workspace identity provider' },
      { key: 'admin.ssoSetup.method.google', why: 'the Google Workspace identity provider' },
      {
        key: 'scans.ci.refusal.organization_mismatchFix',
        why: 'Bitbucket calls a repository owner a workspace',
      },
      { key: 'scans.ci.setup.workspace', why: 'Bitbucket workspace field' },
      { key: 'scans.ci.trust.ownersBitbucket', why: 'Bitbucket workspace owners' },
      { key: 'scans.ci.trust.workspace', why: 'Bitbucket workspace field' },
      { key: 'scans.ci.trust.workspaceHint', why: 'Bitbucket workspace in the repository URL' },
      { key: 'scans.ci.trust.workspaceUuid', why: 'Bitbucket workspace UUID field' },
      { key: 'scans.ci.trust.workspaceUuidHint', why: 'Bitbucket workspace UUID' },
    ],
    catches: 'None in this workspace yet.',
    spares: 'None in this organization yet.',
  },
  {
    lang: 'en',
    pattern: /\bAI analysts?\b/i,
    use: 'AI agent (with the analyst role)',
    allowKeys: [],
    catches: 'The AI analyst reviews it',
    spares: 'The AI agent with the analyst role reviews it',
  },
  {
    lang: 'vi',
    pattern: /cảm biến/i,
    use: 'sensor',
    allowKeys: [
      { key: 'admin.nav.platformSensors.words', why: TYPED },
      { key: 'admin.search.action.addSensor.words', why: TYPED },
    ],
    catches: 'Đã tạo cảm biến',
    spares: 'Đã tạo sensor',
  },
  {
    lang: 'vi',
    pattern: /lượt chạy/i,
    use: 'lần chạy',
    allowKeys: [],
    catches: 'Lượt chạy gần đây',
    spares: 'Lần chạy gần đây',
  },
  {
    lang: 'vi',
    pattern: /nhật ký kiểm tra/i,
    use: 'nhật ký kiểm toán',
    allowKeys: [],
    catches: 'Nhật ký kiểm tra',
    spares: 'Nhật ký kiểm toán',
  },
  {
    lang: 'vi',
    pattern: /\bjobs?\b/i,
    use: 'tác vụ',
    allowKeys: [],
    allowPrefixes: [
      { prefix: 'scans.ci.', why: 'a CI job is the CI provider’s own word (GitHub, GitLab)' },
      { prefix: 'serverText.ci.', why: 'CI notices name a CI job, the CI provider’s own word' },
    ],
    catches: 'Sensor không nhận job mới',
    spares: 'Sensor không nhận tác vụ mới',
  },
  {
    lang: 'vi',
    pattern: /nhiệm vụ/i,
    use: 'công việc',
    allowKeys: [],
    catches: 'Nhiệm vụ khắc phục',
    spares: 'Công việc khắc phục',
  },
  {
    lang: 'vi',
    pattern: /lần quét/i,
    use: 'lượt quét',
    allowKeys: [],
    catches: 'Lần quét gần nhất',
    spares: 'Lượt quét gần nhất',
  },
  {
    lang: 'vi',
    pattern: /\btemplates?\b/i,
    use: 'mẫu',
    allowKeys: [],
    allowPrefixes: [{ prefix: 'scans.ci.', why: 'GitLab names its include type "template"' }],
    catches: 'Template tùy chỉnh',
    spares: 'Mẫu tùy chỉnh',
  },
  {
    lang: 'vi',
    pattern: /\b(passkeys?|heartbeats?|terminal|seeds?|break-glass|ticketing|e-mail)\b/i,
    use: 'the words in server/docs/glossary.md, Vietnamese words (khóa truy cập, tín hiệu kết nối, cửa sổ dòng lệnh, điểm khởi đầu, tài khoản khẩn cấp, quản lý phiếu, email)',
    allowKeys: [{ key: 'admin.nav.securityKeys.words', why: TYPED }],
    catches: 'Dùng khóa bảo mật hoặc passkey',
    spares: 'Dùng khóa bảo mật hoặc khóa truy cập',
  },
  {
    lang: 'vi',
    pattern: /(?<!thông )báo sai|(báo động|cảnh báo) giả/i,
    use: 'dương tính giả, the word of the status',
    allowKeys: [],
    catches: 'Đánh dấu là cảnh báo sai',
    spares: 'Đánh dấu là dương tính giả, không phải thông báo sai',
  },
]

function load(lang: Lang): Record<string, string> {
  const out: Record<string, string> = {}
  const dir = join(DICT, lang)
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.json'))) {
    const j = JSON.parse(readFileSync(join(dir, f), 'utf8')) as Record<string, unknown>
    for (const [k, v] of Object.entries(j)) if (typeof v === 'string') out[k] = v
  }
  return out
}

const DICTS: Record<Lang, Record<string, string>> = { en: load('en'), vi: load('vi') }

describe('glossary vocabulary (server/docs/glossary.md)', () => {
  for (const r of RULES) {
    it(`${r.lang}: no ${r.pattern} (use ${r.use})`, () => {
      const allowed = new Set(r.allowKeys.map((a) => a.key))
      const prefixes = (r.allowPrefixes ?? []).map((a) => a.prefix)
      const hits = Object.entries(DICTS[r.lang])
        .filter(
          ([k, v]) =>
            // A {placeholder} name is not text a person reads.
            r.pattern.test(v.replace(/\{\w+\}/g, '')) &&
            !allowed.has(k) &&
            !prefixes.some((p) => k.startsWith(p))
        )
        .map(([k, v]) => `  ${k}: ${v}`)
      expect(
        hits,
        `${r.lang} text uses a retired word. The glossary (server/docs/glossary.md) says to use "${r.use}":\n${hits.join('\n')}`
      ).toEqual([])
    })

    it(`${r.lang}: ${r.pattern} self-test`, () => {
      expect(r.pattern.test(r.catches)).toBe(true)
      expect(r.pattern.test(r.spares)).toBe(false)
    })

    it(`${r.lang}: ${r.pattern} allow list names real keys with a reason`, () => {
      for (const a of r.allowPrefixes ?? []) expect(a.why.length, a.prefix).toBeGreaterThan(5)
      for (const a of r.allowKeys) {
        expect(a.why.length, a.key).toBeGreaterThan(5)
        expect(DICTS[r.lang][a.key], `${a.key} is not a ${r.lang} key`).toBeDefined()
        expect(r.pattern.test(DICTS[r.lang][a.key]), `${a.key} no longer matches`).toBe(true)
      }
    })
  }
})

/**
 * Two things people call a task: fix work (remediation task, "công việc") and
 * sensor work ("tác vụ"). A remediation text that says "tác vụ" names the other
 * one.
 */
describe('remediation tasks are "công việc" in Vietnamese', () => {
  const REMEDIATION = /^(remediation\w*|emergingThreats|findingApprovals|ticketMapping|vulnPage)\./

  it('in the dictionaries about remediation tasks', () => {
    const hits = Object.entries(DICTS.vi).filter(
      ([k, v]) => REMEDIATION.test(k) && /tác vụ/i.test(v)
    )
    expect(hits).toEqual([])
  })

  it('wherever the English text says remediation task or fix task', () => {
    const hits = Object.entries(DICTS.en)
      .filter(
        ([k, v]) => /\b(remediation|fix) tasks?\b/i.test(v) && /tác vụ/i.test(DICTS.vi[k] ?? '')
      )
      .map(([k]) => `${k}: ${DICTS.vi[k]}`)
    expect(hits).toEqual([])
  })
})
