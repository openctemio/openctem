import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

/**
 * A form with `rideWindow` shows no code field while the step-up window is
 * open. That is only right while every route it calls accepts the window. A
 * route moved to freshStepUp on the server would leave the form without its
 * field until the first refusal, so the pairs are listed here and checked
 * against the route table.
 */

const CONSOLE_SRC = path.resolve(__dirname, '../../..')
const ROUTES_DIR = path.resolve(CONSOLE_SRC, '../../../server/internal/infra/http/routes')

const F = 'features/admin-console/components'

/** File -> number of rideWindow forms in it, and every route they call. */
const RIDE_WINDOW: Record<string, { forms: number; routes: string[] }> = {
  'app/(console)/security/administrators/page.tsx': {
    forms: 1,
    routes: [
      'POST /users/{id}/reset-credentials',
      'PATCH /users/{id}',
      'POST /users/{id}/break-glass-test',
      'DELETE /users/{id}/idp-binding',
    ],
  },
  'app/(console)/security/sessions/page.tsx': {
    forms: 1,
    routes: ['DELETE /console-sessions/{console_session_id}'],
  },
  'app/(console)/system/content-packs/page.tsx': {
    forms: 2,
    routes: ['POST /content-packs/{id}/revoke', 'PUT /content-packs/channels/{channel}'],
  },
  [`${F}/add-content-pack-dialog.tsx`]: {
    forms: 1,
    routes: ['POST /content-packs/', 'POST /content-packs/import'],
  },
  [`${F}/content-catalog-dialogs.tsx`]: {
    forms: 3,
    routes: [
      'POST /content-catalog/import',
      'POST /content-catalog/packages',
      'POST /content-catalog/packages/revoke',
    ],
  },
  [`${F}/instance-scan-zones-card.tsx`]: {
    forms: 1,
    routes: [
      'POST /instance-scan-zones/',
      'PUT /instance-scan-zones/{zone_id}',
      'DELETE /instance-scan-zones/{zone_id}',
      'PUT /instance-scan-zones/{zone_id}/sensors',
      'PUT /instance-scan-zones/{zone_id}/organizations',
    ],
  },
  [`${F}/legal-settings-form.tsx`]: { forms: 1, routes: ['PUT /settings/legal/'] },
  [`${F}/organization-audit-chain-panel.tsx`]: {
    forms: 1,
    routes: ['POST /tenants/{tenantId}/audit-chain/rebaseline'],
  },
  [`${F}/organization-modules-panel.tsx`]: {
    forms: 1,
    routes: [
      'PUT /tenants/{tenantId}/modules/{module_id}/deny',
      'DELETE /tenants/{tenantId}/modules/{module_id}/deny',
    ],
  },
  [`${F}/pending-promotions.tsx`]: {
    forms: 1,
    routes: ['DELETE /administrators/promotions/{id}'],
  },
  [`${F}/platform-sensor-proof-form.tsx`]: {
    forms: 1,
    routes: ['PUT /settings/platform-sensor-proof/', 'PUT /settings/shared-sensor-internal-zones/'],
  },
  [`${F}/scan-policy-form.tsx`]: {
    forms: 1,
    routes: ['PUT /settings/scan-approval-policy/', 'PUT /tenants/{tenantId}/scan-approval-policy'],
  },
  [`${F}/self-service-limits-form.tsx`]: { forms: 1, routes: ['PUT /settings/limits/'] },
  [`${F}/shared-fleet-panels.tsx`]: {
    forms: 1,
    routes: [
      'POST /shared-sensors/{sensor_id}/disable',
      'POST /shared-sensors/{sensor_id}/enable',
      'POST /shared-sensors/{sensor_id}/revoke',
    ],
  },
  [`${F}/shared-sensor-anomaly-form.tsx`]: {
    forms: 1,
    routes: ['PUT /settings/shared-sensor-anomaly/'],
  },
  [`${F}/shared-sensor-enroll.tsx`]: {
    forms: 1,
    routes: ['POST /shared-sensors/enrollment-tokens'],
  },
  [`${F}/shared-sensors-egress-form.tsx`]: {
    forms: 1,
    routes: ['PUT /settings/shared-sensors/egress'],
  },
  [`${F}/shared-sensors-form.tsx`]: { forms: 1, routes: ['PUT /settings/shared-sensors/'] },
  [`${F}/signup-alerts-form.tsx`]: { forms: 1, routes: ['PUT /settings/signup-alerts/'] },
}

/** The two files that implement rideWindow rather than use it. */
const IMPLEMENTATION = [`${F}/admin-confirm-dialog.tsx`, `${F}/step-up-code-hint.tsx`]

// The prop on a dialog (`rideWindow` alone on its line) or the hook option.
const USE = /^\s*rideWindow$|\brideWindow: true\b/gm

function ridingFiles(): Record<string, number> {
  const found: Record<string, number> = {}
  for (const entry of readdirSync(CONSOLE_SRC, { recursive: true, encoding: 'utf8' })) {
    const file = entry.split(path.sep).join('/')
    if (!file.endsWith('.tsx') || file.includes('__tests__') || IMPLEMENTATION.includes(file)) {
      continue
    }
    const count = readFileSync(path.join(CONSOLE_SRC, file), 'utf8').match(USE)?.length ?? 0
    if (count > 0) found[file] = count
  }
  return found
}

/** The text from the bracket at `open` to the one that closes it. */
function balanced(src: string, open: number): string {
  let depth = 0
  for (let i = open; i < src.length; i++) {
    if (src[i] === '(' || src[i] === '{' || src[i] === '[') depth++
    else if (src[i] === ')' || src[i] === '}' || src[i] === ']') {
      depth--
      if (depth === 0) return src.slice(open, i + 1)
    }
  }
  return src.slice(open)
}

/** What a local name is set to: a func literal's body, or a list or call. */
function valueAt(src: string, from: number): string {
  const bracket = src.slice(from).search(/[({]/)
  const head = balanced(src, from + bracket)
  if (!src.slice(from).startsWith('func')) return head
  // A func literal: its parameters first, then its body.
  const after = from + bracket + head.length
  return balanced(src, after + src.slice(after).indexOf('{'))
}

/** A local middleware list or helper the route names, as built before it. */
function definitions(src: string, statement: string, at: number): string {
  const before = src.slice(0, at)
  let out = ''
  for (const [, name] of statement.matchAll(/\b([a-z][A-Za-z]*)(?=\.\.\.|\()/g)) {
    if (name === 'stepUp' || name === 'freshStepUp') continue
    const declared = [...before.matchAll(new RegExp(`\\b${name} := `, 'g'))].at(-1)
    if (!declared) continue
    // The declaration and every later assignment (end = append(end, ...)).
    for (const set of before.slice(declared.index).matchAll(new RegExp(`\\b${name} :?= `, 'g'))) {
      out += `\n${valueAt(src, declared.index + set.index + set[0].length)}`
    }
  }
  return out
}

/** "METHOD /path" -> the route's registration with the middleware it names. */
function routeTable(): Map<string, string> {
  const table = new Map<string, string>()
  for (const file of ['admin.go', 'admin_platform_settings.go']) {
    const src = readFileSync(path.join(ROUTES_DIR, file), 'utf8')
    for (const group of src.matchAll(/router\.Group\("\/api\/v1\/admin(\/[^"]*)"/g)) {
      const block = balanced(src, group.index + 'router.Group'.length)
      for (const route of block.matchAll(/\br\.(POST|PUT|PATCH|DELETE)(?=\("([^"]*)")/g)) {
        const statement = balanced(block, route.index + route[0].length)
        const at = group.index + 'router.Group'.length + route.index
        const key = `${route[1]} ${group[1]}${route[2]}`
        table.set(key, (table.get(key) ?? '') + statement + definitions(src, statement, at))
      }
    }
  }
  return table
}

describe('forms that hide the code field inside the step-up window', () => {
  it('are all listed here with the routes they call', () => {
    const expected = Object.fromEntries(
      Object.entries(RIDE_WINDOW).map(([file, { forms }]) => [file, forms])
    )
    expect(ridingFiles()).toEqual(expected)
  })

  const table = routeTable()
  const routes = [...new Set(Object.values(RIDE_WINDOW).flatMap((v) => v.routes))]

  it.each(routes)('%s accepts the step-up window', (route) => {
    const registration = table.get(route)
    expect(registration, `${route} is not in the route table`).toBeDefined()
    expect(registration).toMatch(/\bstepUp\(/)
    expect(registration).not.toMatch(/FreshStepUp|freshStepUp|auditedFresh/)
  })

  it('reads a fresh route as fresh', () => {
    expect(table.get('PUT /settings/email/')).toMatch(/freshStepUp/)
    expect(table.get('POST /platform-users/{user_id}/reset-link')).toMatch(/auditedFresh/)
  })
})
