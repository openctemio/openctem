import { toDisplayText } from '@/lib/untrusted-text'

type T = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/**
 * The weak parameter of a group of web findings ("query:b" is "Parameter b"),
 * or '' when it has none. Two parameters of one address are two groups, so
 * the row has to say which one it is. The name comes from the scanned site.
 */
export function parameterLabel(t: T, parameter: string | undefined): string {
  const name = toDisplayText((parameter ?? '').replace(/^[a-z_]+:/, ''), 64)
  return name && t('aiWork.group.parameter', 'Parameter {name}', { name })
}
