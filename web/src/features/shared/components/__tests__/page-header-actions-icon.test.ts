/**
 * Guard: a text button among a PageHeader's actions carries an icon.
 * Below 640 px the header's actions are icon squares (the kit's Button turns
 * any button whose first child is an icon into a square there and keeps the
 * label as its accessible name, see IN_PAGE_HEADER in ui/button.tsx). A
 * button with no icon stays a wide text button and squeezes the title (layout
 * matrix kind headerTextAction). Give it an icon, or set `iconOnlyBelow`.
 */
import { execSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'

const WEB = path.resolve(__dirname, '../../../../..')
// A button inside these is not a header action (a dialog or menu it opens).
const OVERLAY = /(Content|Dialog|Sheet|Popover|Menu|Tooltip|Drawer)$/

export function textActionsWithoutIcon(file: string, src: string): string[] {
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const icons = new Set<string>()
  for (const st of sf.statements) {
    if (
      ts.isImportDeclaration(st) &&
      ts.isStringLiteral(st.moduleSpecifier) &&
      st.moduleSpecifier.text === 'lucide-react' &&
      st.importClause?.namedBindings &&
      ts.isNamedImports(st.importClause.namedBindings)
    ) {
      for (const el of st.importClause.namedBindings.elements) icons.add(el.name.text)
    }
  }
  const tag = (n: ts.Node): string | null => {
    if (ts.isJsxElement(n)) return n.openingElement.tagName.getText(sf)
    if (ts.isJsxSelfClosingElement(n)) return n.tagName.getText(sf)
    return null
  }
  const attrs = (n: ts.JsxElement | ts.JsxSelfClosingElement) =>
    ts.isJsxElement(n) ? n.openingElement.attributes : n.attributes
  const hasAttr = (n: ts.JsxElement | ts.JsxSelfClosingElement, name: string) =>
    attrs(n).properties.some((p) => ts.isJsxAttribute(p) && p.name.getText(sf) === name)
  const sizeOf = (n: ts.JsxElement | ts.JsxSelfClosingElement) => {
    const p = attrs(n).properties.find(
      (a): a is ts.JsxAttribute => ts.isJsxAttribute(a) && a.name.getText(sf) === 'size'
    )
    return p?.initializer && ts.isStringLiteral(p.initializer) ? p.initializer.text : ''
  }
  const isIcon = (n: ts.Node): boolean => {
    if (ts.isParenthesizedExpression(n)) return isIcon(n.expression)
    const t = tag(n)
    if (t) return icons.has(t) || t === 'svg' || /Icon$/.test(t)
    // {cond ? <A/> : <B/>} and {cond && <A/>}
    if (ts.isJsxExpression(n) && n.expression) {
      const e = n.expression
      if (ts.isConditionalExpression(e)) return isIcon(e.whenTrue) || isIcon(e.whenFalse)
      if (ts.isBinaryExpression(e)) return isIcon(e.right)
      if (ts.isParenthesizedExpression(e)) return isIcon(e.expression)
      return isIcon(e)
    }
    return false
  }
  /** An icon anywhere below n (an asChild button's link, or a link chosen by a condition). */
  const hasIconBelow = (n: ts.Node): boolean => {
    let found = false
    const walk = (c: ts.Node) => {
      if (found) return
      if ((ts.isJsxElement(c) || ts.isJsxSelfClosingElement(c)) && isIcon(c)) found = true
      else ts.forEachChild(c, walk)
    }
    ts.forEachChild(n, walk)
    return found
  }
  /** The button's own content: its direct children (an icon is one of them). */
  const contentOf = (n: ts.JsxElement): ts.Node[] =>
    n.children.filter((c) => !ts.isJsxText(c) || c.text.trim())

  const out: string[] = []
  const visit = (n: ts.Node, inHeader: boolean) => {
    const t = tag(n)
    if (t && OVERLAY.test(t)) return
    if (t === 'PageHeader' || t === 'SettingsPage' || t === 'DetailPageHeader') {
      // Only the actions: PageHeader's children, SettingsPage's `actions` prop.
      if (t === 'PageHeader' && ts.isJsxElement(n)) n.children.forEach((c) => visit(c, true))
      if (t === 'SettingsPage') {
        const el = ts.isJsxElement(n) ? n.openingElement : (n as ts.JsxSelfClosingElement)
        for (const p of el.attributes.properties)
          if (ts.isJsxAttribute(p) && p.name.getText(sf) === 'actions' && p.initializer)
            visit(p.initializer, true)
      }
      return
    }
    if (inHeader && t === 'Button' && ts.isJsxElement(n)) {
      const size = sizeOf(n)
      const kids = contentOf(n)
      const iconOnly = hasAttr(n, 'iconOnlyBelow') || size.startsWith('icon') || size === 'xs'
      const iconic = hasAttr(n, 'asChild') ? hasIconBelow(n) : kids.some(isIcon)
      if (!iconOnly && !iconic && kids.length > 0) {
        const { line } = sf.getLineAndCharacterOfPosition(n.getStart(sf))
        out.push(`${file}:${line + 1}`)
      }
    }
    ts.forEachChild(n, (c) => visit(c, inHeader))
  }
  ts.forEachChild(sf, (c) => visit(c, false))
  return out
}

describe('PageHeader actions', () => {
  it('every text button among them has an icon (icon square below 640 px)', () => {
    const files = execSync("git ls-files 'src/*.tsx' 'console/src/*.tsx'", {
      cwd: WEB,
      encoding: 'utf8',
    })
      .split('\n')
      .filter((f) => f && !f.includes('/__tests__/') && !f.endsWith('.test.tsx'))
    const report: string[] = []
    for (const f of files) {
      const src = readFileSync(path.join(WEB, f), 'utf8')
      if (!/<(PageHeader|SettingsPage)\b/.test(src)) continue
      report.push(...textActionsWithoutIcon(f, src))
    }
    expect(report).toEqual([])
  }, 60_000)

  it('flags a text button with no icon and leaves an icon button alone', () => {
    const bad = `import { Plus } from 'lucide-react'
export const A = () => <PageHeader title="x"><Button>Add</Button></PageHeader>`
    const good = `import { Plus } from 'lucide-react'
export const A = () => <PageHeader title="x"><Button><Plus />Add</Button>
<Button asChild><Link href="/"><Plus aria-hidden />Go</Link></Button>
<Button iconOnlyBelow="sm">Add</Button></PageHeader>`
    expect(textActionsWithoutIcon('a.tsx', bad)).toEqual(['a.tsx:2'])
    expect(textActionsWithoutIcon('a.tsx', good)).toEqual([])
  })
})
