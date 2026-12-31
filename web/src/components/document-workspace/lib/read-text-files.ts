/** Reads chosen files as text. Nothing is shortened or replaced: a file is taken whole or refused. */

export interface TextFileRules {
  /** Lower-case endings (".md"). */
  extensions: readonly string[]
  maxBytes: number
  /** A reason of the caller's own to refuse a file by its name. */
  refuse?: (name: string) => string | null
}

export type ReadTextFile =
  | { ok: true; name: string; text: string }
  /** reason: kind, large, empty, notText, or what `refuse` answered. */
  | { ok: false; name: string; reason: string }

export async function readTextFile(file: File, rules: TextFileRules): Promise<ReadTextFile> {
  const { name } = file
  const no = (reason: string): ReadTextFile => ({ ok: false, name, reason })
  const refused = rules.refuse?.(name)
  if (refused) return no(refused)
  if (!rules.extensions.some((e) => name.toLowerCase().endsWith(e))) return no('kind')
  if (file.size > rules.maxBytes) return no('large')
  if (file.size === 0) return no('empty')
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(
      new Uint8Array(await file.arrayBuffer())
    )
    return text.includes('\0') ? no('notText') : { ok: true, name, text }
  } catch {
    return no('notText')
  }
}
