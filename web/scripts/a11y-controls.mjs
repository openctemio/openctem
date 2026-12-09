// Two keyboard and screen-reader defects that show in the source, found by
// reading the JSX (web/docs/ui-style-contract.md, "Keyboard and screen
// readers"). Scope: the tenant app (src/) and the platform console
// (console/src/). src/lib/__tests__/a11y-controls-ratchet.test.ts runs both.
//
// 1. findUnnamedIconButtons: a <Button> or <button> whose content is only an
//    icon (a component imported from lucide-react, an <svg>, a `*Icon`
//    component, or a `{cond ? <Icon/> : <Icon/>}` of icons) and that has no
//    accessible name: no aria-label, aria-labelledby or title, no visually
//    hidden label (<span className="sr-only">) and no spread props that may
//    carry one. A Tooltip around it is not a name: the tooltip's text is
//    only a description, and only while it is open. Use <IconButton label>.
//
// 2. findClickOnlyElements: an element that is not a control (div, span, li,
//    tr, td, img, ... or the kit's TableRow, TableCell, Card) with onClick
//    and no key handler (onKeyDown, onKeyUp, onKeyPress): a mouse can use it,
//    a keyboard cannot reach or press it. A handler that only stops the
//    click from bubbling (`e.stopPropagation()`) is not an action and is not
//    counted. Use a <button>, a link, or role + tabIndex + a key handler.
//
// A real exception carries `a11y-ok: <reason>` on the element's first line.
// usage: node scripts/a11y-controls.mjs   (from web/)
import { readFileSync } from 'node:fs'
import { execSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

// aria-hidden: a placeholder kept out of the accessibility tree (and the tab order).
const NAME_ATTRS = new Set(['aria-label', 'aria-labelledby', 'title', 'aria-hidden'])
const KEY_ATTRS = new Set(['onKeyDown', 'onKeyUp', 'onKeyPress'])
const STATIC_TAGS = new Set([
  'div',
  'span',
  'li',
  'ul',
  'ol',
  'tr',
  'td',
  'th',
  'p',
  'img',
  'section',
  'article',
  'header',
  'footer',
  'main',
  'aside',
  'nav',
  'figure',
  'svg',
  'g',
  'path',
  'circle',
  'rect',
  'dd',
  'dt',
  'dl',
  'label',
  'TableRow',
  'TableCell',
  'Card',
  'CardContent',
  'CardHeader',
])

function sourceFiles(web) {
  return execSync("git ls-files 'src/*.tsx' 'console/src/*.tsx'", { cwd: web, encoding: 'utf8' })
    .split('\n')
    .filter((f) => f && !/__tests__|\.test\.tsx$|\.stories\.tsx$/.test(f))
}

function scan(web, visitFile) {
  const out = new Map()
  for (const f of sourceFiles(web)) {
    const src = readFileSync(path.join(web, f), 'utf8')
    const sf = ts.createSourceFile(f, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
    const lines = src.split('\n')
    const hits = []
    const lineOf = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    const escaped = (line) =>
      lines[line - 1]?.includes('a11y-ok:') || lines[line - 2]?.includes('a11y-ok:')
    visitFile(sf, src, (n) => {
      const line = lineOf(n)
      if (!escaped(line)) hits.push(line)
    })
    if (hits.length) out.set(f, hits)
  }
  return out
}

const attrName = (sf, p) => (ts.isJsxAttribute(p) ? p.name.getText(sf) : null)

export function findUnnamedIconButtons(web) {
  return scan(web, (sf, src, hit) => {
    if (!src.includes('<Button') && !src.includes('<button')) return
    const icons = new Set()
    for (const st of sf.statements) {
      if (
        ts.isImportDeclaration(st) &&
        st.moduleSpecifier.text === 'lucide-react' &&
        st.importClause?.namedBindings
      ) {
        for (const el of st.importClause.namedBindings.elements ?? []) icons.add(el.name.text)
      }
    }
    const tagName = (n) => (ts.isJsxElement(n) ? n.openingElement.tagName : n.tagName).getText(sf)
    const isIconEl = (n) => {
      if (!ts.isJsxSelfClosingElement(n) && !ts.isJsxElement(n)) return false
      const t = tagName(n)
      return icons.has(t) || t === 'svg' || /^[A-Z]\w*Icon$/.test(t)
    }
    const isIconExpr = (e) => {
      while (ts.isParenthesizedExpression(e)) e = e.expression
      if (ts.isConditionalExpression(e)) return isIconExpr(e.whenTrue) && isIconExpr(e.whenFalse)
      if (
        ts.isBinaryExpression(e) &&
        e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
      )
        return isIconExpr(e.right)
      return isIconEl(e)
    }
    const isIcon = (k) =>
      isIconEl(k) || (ts.isJsxExpression(k) && !!k.expression && isIconExpr(k.expression))
    const meaningful = (kids) =>
      kids.filter(
        (k) =>
          !(ts.isJsxText(k) && k.text.trim() === '') && !(ts.isJsxExpression(k) && !k.expression)
      )
    const visit = (n) => {
      if (ts.isJsxElement(n) && (tagName(n) === 'Button' || tagName(n) === 'button')) {
        const props = n.openingElement.attributes.properties
        const names = (ps) =>
          ps.some((p) => ts.isJsxSpreadAttribute(p) || NAME_ATTRS.has(attrName(sf, p)))
        let named = names(props)
        let kids = n.children
        if (props.some((p) => attrName(sf, p) === 'asChild')) {
          // The child element is the control: its own name counts.
          const m = meaningful(kids)
          const child = m.length === 1 && ts.isJsxElement(m[0]) ? m[0] : null
          kids = child ? child.children : []
          named = named || (!!child && names(child.openingElement.attributes.properties))
        }
        const m = meaningful(kids)
        if (!named && m.length > 0 && m.every(isIcon)) hit(n)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  })
}

/** `(e) => e.stopPropagation()` or `(e) => { e.stopPropagation() }`: not an action. */
function onlyStopsPropagation(init) {
  if (!init || !ts.isJsxExpression(init) || !init.expression) return false
  const f = init.expression
  if (!ts.isArrowFunction(f) && !ts.isFunctionExpression(f)) return false
  const stmts = ts.isBlock(f.body)
    ? f.body.statements
    : [ts.factory.createExpressionStatement(f.body)]
  return (
    stmts.length > 0 &&
    stmts.every(
      (s) =>
        ts.isExpressionStatement(s) &&
        ts.isCallExpression(s.expression) &&
        ts.isPropertyAccessExpression(s.expression.expression) &&
        /^(stopPropagation|preventDefault)$/.test(s.expression.expression.name.text)
    )
  )
}

export function findClickOnlyElements(web) {
  return scan(web, (sf, src, hit) => {
    if (!src.includes('onClick')) return
    // A row or card whose name is a RowNameLink: the link is its keyboard
    // way to the same detail, the click on the rest is a pointer shortcut.
    const holdsRowLink = (n) => {
      let found = false
      const look = (c) => {
        if (found) return
        if ((ts.isJsxElement(c) || ts.isJsxSelfClosingElement(c)) && c !== n) {
          const tag = (ts.isJsxElement(c) ? c.openingElement : c).tagName.getText(sf)
          if (tag === 'RowNameLink') found = true
        }
        ts.forEachChild(c, look)
      }
      look(n)
      return found
    }
    const visit = (n) => {
      const open = ts.isJsxElement(n) ? n.openingElement : ts.isJsxSelfClosingElement(n) ? n : null
      if (open && STATIC_TAGS.has(open.tagName.getText(sf))) {
        const props = open.attributes.properties
        const click = props.find((p) => attrName(sf, p) === 'onClick')
        const keys = props.some((p) => ts.isJsxSpreadAttribute(p) || KEY_ATTRS.has(attrName(sf, p)))
        if (click && !keys && !onlyStopsPropagation(click.initializer) && !holdsRowLink(n)) hit(n)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  })
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  for (const [label, found] of [
    ['icon-only buttons without a name', findUnnamedIconButtons(web)],
    ['click-only elements', findClickOnlyElements(web)],
  ]) {
    let total = 0
    for (const [f, lines] of found) {
      total += lines.length
      console.log(`${f}: ${lines.join(', ')}`)
    }
    console.log(`${label}: ${total} in ${found.size} files\n`)
  }
}
