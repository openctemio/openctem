/**
 * Reads the answer of the person who registered the app at the provider, as it
 * comes out of a mail or a chat: quoted, bold, with odd spaces and hyphens.
 * A client secret found in it is reported, never returned.
 */

export type ReplyProvider = 'entra_id' | 'google_workspace'

export type ParsedReply =
  /** One value without a label: it goes to the field it was pasted in. */
  | { kind: 'value'; value: string }
  | {
      kind: 'fill'
      directoryId?: string
      clientId?: string
      expiresOn?: string
      containsSecret: boolean
    }
  | { kind: 'problem'; problem: 'ambiguous' | 'same'; containsSecret: boolean }

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const GOOGLE_ID = /^(?=.*[\d.])[a-z0-9._-]{6,}$/i

type Field = 'directoryId' | 'clientId' | 'expiresOn'

const LABELS: Record<Field, string> = {
  // i18n-ok: labels the parser looks for
  directoryId: 'directory \\(tenant\\) id|tenant id|mã thư mục',
  // i18n-ok: labels the parser looks for
  clientId: 'application \\(client\\) id|client id|mã ứng dụng',
  // i18n-ok: labels the parser looks for
  expiresOn: 'secret expires|ngày (?:mã bí mật )?hết hạn',
}

const labelled = (label: string) =>
  new RegExp(`^(?:${label})(?:\\s*\\([^)]*\\))?(?:\\s*[:=]\\s*|\\s+|$)(.*)$`, 'i')

const FIELDS = (Object.keys(LABELS) as Field[]).map(
  (field) => [field, labelled(LABELS[field])] as const
)

// A secret needs ":" after its label, or the label alone on its line: our own
// message says "Copy the Client secret at once".
const SECRET_LABEL = /^(?:value|client secret|mã bí mật)(?:\s*\([^)]*\))?\s*(?:[:=]\s*(.*))?$/i

/** Whether a secret field holds the Secret ID (a UUID) instead of the secret. */
export function isSecretId(value: string): boolean {
  return UUID.test(value.trim())
}

function lines(text: string): string[] {
  return text
    .replace(/[\u200b-\u200d\u2060\ufeff*]/g, '')
    .replace(/[\u00a0\u202f]/g, ' ')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .split(/\r\n|\r|\n|\u2028/)
    .map((line) => line.replace(/^[>\s]+/, '').trim())
    .filter(Boolean)
}

function isDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false
  const date = new Date(`${value}T00:00:00Z`)
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value)
}

export function parseReply(text: string, provider: ReplyProvider): ParsedReply {
  const isId = (v: string) => (provider === 'entra_id' ? UUID.test(v) : GOOGLE_ID.test(v))
  const found: Record<Field, Set<string>> = {
    directoryId: new Set(),
    clientId: new Set(),
    expiresOn: new Set(),
  }
  let containsSecret = false
  let anyLabel = false

  const all = lines(text)
  all.forEach((line, i) => {
    const next = all[i + 1] ?? ''

    const secret = SECRET_LABEL.exec(line)
    if (secret) {
      const value = secret[1]?.trim() || next
      // A secret is one word; a sentence or the next label is not.
      if (/^\S{8,}$/.test(value)) {
        containsSecret = true
        anyLabel = true
      }
      return
    }

    for (const [field, pattern] of FIELDS) {
      const match = pattern.exec(line)
      if (!match) continue
      const value = match[1].trim() || next
      if (field === 'expiresOn' ? isDate(value) : isId(value)) found[field].add(value)
      anyLabel ||= found[field].size > 0
      return
    }
  })

  if (!anyLabel) {
    const ids = all.flatMap((line) => line.split(/\s+/)).filter(isId)
    if (provider === 'entra_id' ? ids.length > 1 : ids.length > 1 && ids.length === all.length) {
      return { kind: 'problem', problem: 'ambiguous', containsSecret }
    }
    return { kind: 'value', value: text.trim() }
  }

  if (Object.values(found).some((values) => values.size > 1)) {
    return { kind: 'problem', problem: 'ambiguous', containsSecret }
  }
  const [directoryId] = found.directoryId
  const [clientId] = found.clientId
  const [expiresOn] = found.expiresOn
  if (directoryId && clientId && directoryId.toLowerCase() === clientId.toLowerCase()) {
    return { kind: 'problem', problem: 'same', containsSecret }
  }
  return {
    kind: 'fill',
    ...(directoryId && { directoryId }),
    ...(clientId && { clientId }),
    ...(expiresOn && { expiresOn }),
    containsSecret,
  }
}
