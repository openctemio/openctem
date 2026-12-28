import fs from 'fs'
import path from 'path'

const APP = path.resolve(__dirname, '../../src/app/(dashboard)')
/** The account area (its own shell): its pages are settings pages too. */
const ACCOUNT = path.resolve(__dirname, '../../src/app/(account)')

/** Static routes of the dashboard shell and the account area, from their page files. */
export function staticRoutes(): string[] {
  const out: string[] = []
  const walk = (dir: string, segs: string[]) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!e.isDirectory()) {
        if (e.name === 'page.tsx') out.push('/' + segs.filter(Boolean).join('/'))
        continue
      }
      if (e.name.startsWith('_') || e.name === '__tests__' || e.name.startsWith('@')) continue
      const seg = /^\(.*\)$/.test(e.name) ? '' : e.name
      walk(path.join(dir, e.name), [...segs, seg])
    }
  }
  walk(APP, [])
  walk(ACCOUNT, [])
  return [...new Set(out)].filter((r) => !r.includes('[')).sort()
}
