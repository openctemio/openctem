/**
 * Context links: the object a page was opened from, and the context a form
 * starts with, carried in the address. `from=<kind>:<id>`
 * names where the person came from; the page shows a "From: <name>" back link
 * and nothing else changes. Context such as `assets=` or `group=` only fills a
 * form: the person still confirms it, and the server checks permission, tenant
 * and scope on every request. A link is never a grant.
 *
 * Values are user-editable input: the kind must be a known one and the id a
 * UUID, or the value is ignored. Ids are path-encoded where they reach a route.
 */

import { assetGroupHref } from '@/features/asset-groups/lib/group-link'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** The objects a page can be opened from. */
export const CONTEXT_KINDS = ['asset', 'asset_group', 'sensor', 'scan', 'finding'] as const
export type ContextKind = (typeof CONTEXT_KINDS)[number]

export interface ContextRef {
  kind: ContextKind
  id: string
}

/** True for a UUID (the only id shape a context link carries). */
export function isContextId(id: string | null | undefined): id is string {
  return !!id && UUID_RE.test(id)
}

/** The `from` value for an object. */
export function fromValue(kind: ContextKind, id: string): string {
  return `${kind}:${id}`
}

/** The object a `from` value names, or null when it is not a valid one. */
export function parseFrom(raw: string | null | undefined): ContextRef | null {
  if (!raw) return null
  const i = raw.indexOf(':')
  if (i <= 0) return null
  const kind = raw.slice(0, i)
  const id = raw.slice(i + 1)
  if (!(CONTEXT_KINDS as readonly string[]).includes(kind) || !isContextId(id)) return null
  return { kind: kind as ContextKind, id }
}

/** The page of an object: where the "From" link goes back to. */
export function contextHref({ kind, id }: ContextRef): string {
  const seg = encodeURIComponent(id)
  switch (kind) {
    case 'asset':
      return `/assets/${seg}`
    case 'asset_group':
      return assetGroupHref(id)
    case 'sensor':
      return `/sensors?sensor=${seg}`
    case 'scan':
      return `/scans/${seg}`
    case 'finding':
      return `/findings/${seg}`
  }
}

/** The API read of an object, for its name (tenant- and scope-checked there). */
export function contextEndpoint({ kind, id }: ContextRef): string {
  const seg = encodeURIComponent(id)
  switch (kind) {
    case 'asset':
      return `/api/v1/assets/${seg}`
    case 'asset_group':
      return `/api/v1/asset-groups/${seg}`
    case 'sensor':
      return `/api/v1/sensors/${seg}`
    case 'scan':
      return `/api/v1/scans/${seg}`
    case 'finding':
      return `/api/v1/findings/${seg}`
  }
}

/** A path with query params; empty values are left out. */
export function hrefWith(path: string, params: Record<string, string | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v)
  const s = q.toString()
  return s ? `${path}?${s}` : path
}

/** Most asset ids one New scan link carries (the address stays short). */
export const MAX_CONTEXT_ASSETS = 100

/**
 * The New scan form, filled with assets or one asset group. The form opens
 * on the Scans page (`?new=scan`); the person reviews it before it starts.
 */
export function newScanHref(ctx: {
  assetIds?: string[]
  groupId?: string
  from?: ContextRef
}): string {
  const assets = (ctx.assetIds ?? []).filter(isContextId).slice(0, MAX_CONTEXT_ASSETS)
  return hrefWith('/scans', {
    new: 'scan',
    assets: assets.length ? assets.join(',') : undefined,
    group: isContextId(ctx.groupId) ? ctx.groupId : undefined,
    from: ctx.from ? fromValue(ctx.from.kind, ctx.from.id) : undefined,
  })
}

/** The New scan context an address carries: valid ids only, capped. */
export function scanContextFromSearch(search: URLSearchParams): {
  assetIds: string[]
  groupIds: string[]
} {
  const assetIds = [
    ...new Set(
      (search.get('assets') ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(isContextId)
    ),
  ].slice(0, MAX_CONTEXT_ASSETS)
  const group = search.get('group')
  return { assetIds, groupIds: isContextId(group) ? [group] : [] }
}
