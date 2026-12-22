/**
 * Finds user-visible text written straight into components instead of going
 * through `t()`: JSX text, text-bearing JSX attributes, string literals shown
 * through JSX expressions, object properties that become labels, and toast
 * messages. Used by literal-ui-text-ratchet.test.ts (whole app, counts can only
 * go down) and features/scans no-literal-ui-text.test.ts (zero).
 *
 * A real exception (a product name, a code sample) carries `i18n-ok: <reason>`
 * in a comment on the same line or the line above.
 */
import ts from 'typescript'
import { withoutAllowed } from './literal-ui-text-allow'

const TEXT_ATTRIBUTES = new Set([
  'placeholder',
  'title',
  'aria-label',
  'aria-description',
  'aria-placeholder',
  'alt',
  'label',
  'description',
  'emptyMessage',
  'tooltip',
  'aria-roledescription',
  'aria-valuetext',
  'emptyTitle',
  'emptyDescription',
  'confirmLabel',
  'cancelLabel',
  'submitLabel',
  'actionLabel',
  'helperText',
  'sublabel',
  'subtitle',
  'heading',
  'srLabel',
  'meta',
  'headline',
  'caption',
])

/** Object properties whose string value is shown to people (column headers, option labels...). */
const TEXT_PROPERTIES = new Set([
  'header',
  'label',
  'title',
  'description',
  'placeholder',
  'emptyMessage',
  'tooltip',
  'hint',
])

export interface LiteralFinding {
  line: number
  kind:
    | 'jsx-text'
    | 'attribute'
    | 'expression'
    | 'toast'
    | 'property'
    | 'constant'
    | 'return'
    | 'validation'
  text: string
  /** For a word table or label variable: its name (see tableReferencesOutsideT). */
  table?: string
  /** The table is exported: other files may show it. */
  exported?: boolean
}

/** Prose, not a code sample: has letters, and is not all host names / paths / patterns. */
const hasWords = (raw: string) => {
  const s = withoutAllowed(raw.replace(/&\w+;/g, ' '))
  return (
    /[\p{L}]{2,}/u.test(s) &&
    !s
      .trim()
      .split(/\s+/)
      .every((tok) => /[./:*@_\\]|^\d+$|^[a-z0-9]+(-[a-z0-9]+)+$/.test(tok))
  )
}

/** A variable that holds screen words: LABELS, titles, copy, hints, messages... */
const WORD_TABLE_NAME = /(label|title|text|copy|hint|message|caption|heading|description)s?$/i
/** A helper that turns data into words: formatDay, relativeLabel, describeStatus... */
const WORD_HELPER_NAME =
  /(label|title|text|heading|message|caption|describe|format|relative|ago|summary)/i
/** zod methods whose string argument is the message a person reads. */
const VALIDATION_METHODS = new Set([
  'min',
  'max',
  'length',
  'email',
  'url',
  'uuid',
  'regex',
  'refine',
  'nonempty',
  'positive',
  'int',
])

/** True when the call is z.<...>.method(...), a zod chain. */
const isZodChain = (node: ts.Expression): boolean => {
  let n: ts.Expression = node
  for (;;) {
    if (ts.isCallExpression(n)) n = n.expression
    else if (ts.isPropertyAccessExpression(n)) n = n.expression
    else break
  }
  return ts.isIdentifier(n) && n.text === 'z'
}

/** A catalog key: activity.item.cancel, scans.scanType.full. */
const DICTIONARY_KEY = /^[a-z][A-Za-z0-9]*(\.[A-Za-z0-9:_-]+)+$/

/**
 * Of the word tables named in `names`, those that this file uses anywhere but as
 * an argument of t(): a table that is only the English fallback of a catalog
 * lookup is not screen text, one that is rendered or returned as it is, is.
 */
const isTranslateCall = (n: ts.Node) =>
  ts.isCallExpression(n) && ts.isIdentifier(n.expression) && TRANSLATORS.has(n.expression.text)
const inTranslateCall = (node: ts.Node) => {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent)
    if (isTranslateCall(n)) return true
  return false
}
/**
 * `const en = TABLE[x]`: the table is proven when every later use of `en` in
 * the same scope is an argument of a translator call.
 */
/** `x ? ... : ...`, `x && ...`, `if (x)`, `!x`: the value is tested, not shown. */
const isTested = (n: ts.Node): boolean => {
  const p = n.parent
  if (ts.isConditionalExpression(p)) return p.condition === n
  if (ts.isPrefixUnaryExpression(p)) return p.operator === ts.SyntaxKind.ExclamationToken
  if (ts.isIfStatement(p)) return p.expression === n
  if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    return p.left === n
  return false
}
// The expression a reference is part of, up to the enclosing statement: T[x] or T[x] ?? ''.
const outermost = (n: ts.Node): ts.Node => {
  let cur = n
  while (
    ts.isElementAccessExpression(cur.parent) ||
    ts.isPropertyAccessExpression(cur.parent) ||
    ts.isAsExpression(cur.parent) ||
    ts.isParenthesizedExpression(cur.parent) ||
    ts.isNonNullExpression(cur.parent)
  )
    cur = cur.parent
  return cur
}
const isBindingName = (n: ts.Identifier) =>
  (ts.isVariableDeclaration(n.parent) && n.parent.name === n) || ts.isBindingElement(n.parent)
/** The names a parameter or declaration binds; from an object pattern only the text fields. */
const bindNames = (name: ts.BindingName, into: Set<string>) => {
  if (ts.isIdentifier(name)) into.add(name.text)
  else if (ts.isObjectBindingPattern(name)) {
    for (const e of name.elements) {
      const prop = e.propertyName && ts.isIdentifier(e.propertyName) ? e.propertyName.text : ''
      const own = ts.isIdentifier(e.name) ? e.name.text : ''
      if (ts.isIdentifier(e.name) && TEXT_PROPERTIES.has(prop || own)) into.add(own)
    }
  } else name.elements.forEach((e) => ts.isBindingElement(e) && bindNames(e.name, into))
}

/**
 * Every use of the bound names inside `scope`: a text field (`x.label`) or the
 * value itself must be an argument of t() or only be tested; any other field
 * (`x.key`) is not screen text and is free.
 */
const boundUses = (scope: ts.Node, bound: ReadonlySet<string>) => {
  let ok = true
  let reachedT = false
  let onlyOtherFields = false
  const walk = (n: ts.Node) => {
    if (ts.isIdentifier(n) && bound.has(n.text) && !isBindingName(n)) {
      const p = n.parent
      const isName = ts.isPropertyAccessExpression(p) && p.name === n
      const arrayMethod =
        ts.isPropertyAccessExpression(p) && p.expression === n && ARRAY_METHODS.has(p.name.text)
      const otherField =
        ts.isPropertyAccessExpression(p) &&
        p.expression === n &&
        !TEXT_PROPERTIES.has(p.name.text) &&
        !arrayMethod
      const isKeyOfLiteral =
        (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name === n
      if (otherField) onlyOtherFields = true
      if (!isName && !otherField && !isKeyOfLiteral) {
        if (inTranslateCall(n)) reachedT = true
        else if (!(isTested(n) || (ts.isPropertyAccessExpression(p) && isTested(p)))) ok = false
      }
    }
    ts.forEachChild(n, walk)
  }
  walk(scope)
  return { ok, reachedT, onlyOtherFields }
}

const ARRAY_METHODS = new Set([
  'map',
  'forEach',
  'flatMap',
  'find',
  'some',
  'every',
  'reduce',
  'filter',
  'sort',
  'slice',
  'toSorted',
  'at',
  'join',
  'entries',
  'values',
  'keys',
])
/** `label(x, t)`: the helper is handed the translator and translates what it reads. */
const passesTranslator = (call: ts.CallExpression) =>
  call.arguments.some((a) => ts.isIdentifier(a) && TRANSLATORS.has(a.text))
const ELEMENT_KEEPERS = new Set(['filter', 'sort', 'slice', 'toSorted'])
const ELEMENT_READERS = new Set(['map', 'forEach', 'flatMap', 'find', 'some', 'every', 'reduce'])

/**
 * `TABLE.map((i) => ...)`, `TABLE.filter(...).map(...)`, `Object.entries(TABLE)
 * .map(([k, v]) => ...)`, `for (const i of TABLE)`: true when the callback or the
 * loop only hands the text fields to t(); false when it shows one; null when the
 * reference is not read like that.
 */
const elementsFlowToTranslation = (ref: ts.Node): boolean | null => {
  let cur: ts.Node = ref
  let entries = false
  const outer = cur.parent
  if (
    ts.isCallExpression(outer) &&
    outer.arguments[0] === cur &&
    /^Object\.(entries|values)$/.test(outer.expression.getText())
  ) {
    entries = outer.expression.getText() === 'Object.entries'
    cur = outer
  }
  if (ts.isForOfStatement(cur.parent) && cur.parent.expression === cur) {
    const init = cur.parent.initializer
    if (!ts.isVariableDeclarationList(init) || init.declarations.length !== 1) return false
    const bound = new Set<string>()
    const name = init.declarations[0].name
    if (entries && ts.isArrayBindingPattern(name)) {
      const v = name.elements[1]
      if (v && ts.isBindingElement(v)) bindNames(v.name, bound)
    } else bindNames(name, bound)
    return boundUses(cur.parent.statement, bound).ok
  }
  for (;;) {
    const pa = cur.parent
    if (!ts.isPropertyAccessExpression(pa) || pa.expression !== cur) return null
    const call = pa.parent
    const method = pa.name.text
    if (!ts.isCallExpression(call) || call.expression !== pa) return null
    if (!ELEMENT_KEEPERS.has(method) && !ELEMENT_READERS.has(method)) return null
    const cb = call.arguments[0]
    if (!cb || !(ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) return false
    const bound = new Set<string>()
    const param = cb.parameters[method === 'reduce' ? 1 : 0]
    if (param) {
      if (entries && ts.isArrayBindingPattern(param.name)) {
        const v = param.name.elements[1]
        if (v && ts.isBindingElement(v)) bindNames(v.name, bound)
      } else bindNames(param.name, bound)
    }
    if (!boundUses(cb.body, bound).ok) return false
    if (!ELEMENT_KEEPERS.has(method)) return true
    cur = call
  }
}

const reachesOnlyTranslation = (ref: ts.Node): boolean => {
  const flow = elementsFlowToTranslation(ref)
  if (flow !== null) return flow
  let decl: ts.Node | undefined = ref.parent
  while (decl && !ts.isVariableDeclaration(decl) && !ts.isStatement(decl)) {
    if (ts.isFunctionLike(decl) || ts.isJsxElement(decl) || ts.isJsxSelfClosingElement(decl))
      return false
    decl = decl.parent
  }
  if (!decl || !ts.isVariableDeclaration(decl)) return false
  if (decl.initializer && !(decl.initializer.pos <= ref.pos && ref.end <= decl.initializer.end))
    return false
  const bound = new Set<string>()
  const collect = (n: ts.BindingName) => {
    if (ts.isIdentifier(n)) bound.add(n.text)
    else n.elements.forEach((e) => ts.isBindingElement(e) && collect(e.name))
  }
  collect(decl.name)
  const scope = decl.parent.parent.parent // VariableDeclarationList > VariableStatement > block
  const { ok, reachedT, onlyOtherFields } = boundUses(scope, bound)
  const exported =
    ts.isVariableStatement(decl.parent.parent) &&
    !!decl.parent.parent.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
  return ok && (reachedT || onlyOtherFields) && !exported
}

/**
 * Where each table is used outside t(): the name of the named helper function
 * the use sits in, or '*' for a use in a component, JSX or top-level code.
 */
export function tableUses(
  fileName: string,
  source: string,
  names: ReadonlySet<string>
): Map<string, Set<string>> {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const outside = new Map<string, Set<string>>()
  const holder = (node: ts.Node): string => {
    for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
      let name: string | undefined
      if (ts.isFunctionDeclaration(n) && n.name) name = n.name.text
      else if (
        (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) &&
        ts.isVariableDeclaration(n.parent) &&
        ts.isIdentifier(n.parent.name)
      )
        name = n.parent.name.text
      if (name) return /^[A-Z]/.test(name) || /^use[A-Z]/.test(name) ? '*' : name
    }
    return '*'
  }
  /** Object.keys(T), `k in T`, has(T, k), hasOwnProperty.call(T, k): the keys, never the words. */
  const readsKeysOnly = (node: ts.Node) => {
    const p = node.parent
    if (
      ts.isBinaryExpression(p) &&
      p.operatorToken.kind === ts.SyntaxKind.InKeyword &&
      p.right === node
    )
      return true
    if (!ts.isCallExpression(p) || !p.arguments.includes(node as ts.Expression)) return false
    const callee = p.expression.getText(sf)
    return (
      callee === 'Object.keys' ||
      /(^|\.)(has|hasOwn|hasOwnProperty\.call)$/.test(callee) ||
      callee === 'Object.prototype.hasOwnProperty.call'
    )
  }
  const visit = (node: ts.Node) => {
    if (ts.isIdentifier(node) && names.has(node.text)) {
      const p = node.parent
      const isDeclaration =
        (ts.isVariableDeclaration(p) && p.name === node) ||
        ts.isImportSpecifier(p) ||
        ts.isExportSpecifier(p)
      const isProperty = ts.isPropertyAccessExpression(p) && p.name === node
      const isKey =
        (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name === node
      let inType = false
      for (let n: ts.Node | undefined = p; n; n = n.parent) {
        if (ts.isTypeQueryNode(n) || ts.isTypeNode(n)) inType = true
      }
      if (
        !isDeclaration &&
        !isProperty &&
        !isKey &&
        !inType &&
        !inTranslateCall(node) &&
        !readsKeysOnly(node) &&
        !isTested(outermost(node)) &&
        !reachesOnlyTranslation(node)
      )
        outside.set(node.text, (outside.get(node.text) ?? new Set<string>()).add(holder(node)))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return outside
}

/** Of `names`, the tables this one file uses outside t() (see tableUses). */
export function tableReferencesOutsideT(
  fileName: string,
  source: string,
  names: ReadonlySet<string>
): Set<string> {
  return new Set(tableUses(fileName, source, names).keys())
}

/**
 * The tables whose English words can reach the screen: used in a component or
 * in JSX, or returned by a helper function that some caller shows without t().
 * A table that only a helper reads, and every call of that helper sits inside
 * t(key, helper(x)), is an English fallback and is not screen text. Helpers are
 * matched by name across files, so a name used twice is judged by the worse one.
 */
export function tablesShownRaw(
  files: ReadonlyMap<string, string>,
  names: ReadonlySet<string>,
  local: ReadonlyMap<string, string> = new Map()
): Set<string> {
  const uses = new Map<string, Set<string>>()
  for (const [file, text] of files) {
    for (const [table, holders] of tableUses(file, text, names)) {
      if (local.has(table) && local.get(table) !== file) continue
      uses.set(table, new Set([...(uses.get(table) ?? []), ...holders]))
    }
  }
  const helpers = new Set<string>()
  for (const holders of uses.values()) for (const h of holders) if (h !== '*') helpers.add(h)
  // A helper is raw when any use of its name is not an argument of a translator call.
  const rawHelpers = new Set<string>()
  for (const [file, text] of files) {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
    const walk = (n: ts.Node) => {
      if (ts.isIdentifier(n) && helpers.has(n.text)) {
        const p = n.parent
        const declares =
          (ts.isFunctionDeclaration(p) && p.name === n) ||
          (ts.isVariableDeclaration(p) && p.name === n) ||
          ts.isImportSpecifier(p) ||
          ts.isExportSpecifier(p)
        const isKey = ts.isPropertyAccessExpression(p) && p.name === n
        let wrapped = false
        for (let a: ts.Node | undefined = p; a; a = a.parent) {
          if (
            ts.isCallExpression(a) &&
            ts.isIdentifier(a.expression) &&
            TRANSLATORS.has(a.expression.text)
          )
            wrapped = true
        }
        const called = ts.isCallExpression(p) && p.expression === n
        if (
          !declares &&
          !isKey &&
          !(called && (wrapped || passesTranslator(p) || reachesOnlyTranslation(p)))
        )
          rawHelpers.add(n.text)
      }
      ts.forEachChild(n, walk)
    }
    walk(sf)
  }
  const shown = new Set<string>()
  for (const [table, holders] of uses) {
    if ([...holders].some((h) => h === '*' || rawHelpers.has(h))) shown.add(table)
  }
  return shown
}

/** Callee names that turn an English fallback into the reader's language. */
const TRANSLATORS = new Set(['t', 'tr', 'translate'])

/** The variable an object or array literal of words is declared as: `const NAME = [{ label }]`. */
const tableOwner = (node: ts.Node): { name: string; exported: boolean } | undefined => {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (ts.isFunctionLike(n) || ts.isCallExpression(n) || ts.isJsxElement(n)) return undefined
    if (ts.isVariableDeclaration(n)) {
      if (!ts.isIdentifier(n.name)) return undefined
      const st = n.parent.parent
      return {
        name: n.name.text,
        exported:
          ts.isVariableStatement(st) &&
          !!st.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword),
      }
    }
  }
  return undefined
}

const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isParenthesizedExpression(e)
    ? unwrap(e.expression)
    : e

export function findLiteralUiText(fileName: string, source: string): LiteralFinding[] {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const out: LiteralFinding[] = []
  const lines = source.split('\n')
  const seen = new Set<number>()
  const starts = new Map<LiteralFinding, number>()
  const add = (node: ts.Node, kind: LiteralFinding['kind'], text: string) => {
    const start = node.getStart(sf)
    if (seen.has(start)) return
    seen.add(start)
    const { line } = sf.getLineAndCharacterOfPosition(start)
    if (/i18n-ok:/.test(lines[line] ?? '') || /i18n-ok:/.test(lines[line - 1] ?? '')) return
    const finding = { line: line + 1, kind, text: text.trim().slice(0, 80) }
    starts.set(finding, start)
    out.push(finding)
  }
  // String literals that reach the screen through a JSX expression:
  // {cond ? 'a' : 'b'}, {'a'}, {x && 'a'}, {x ?? 'a'}, `template ${x}`.
  const visitShown = (node: ts.Node) => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      if (hasWords(node.text)) add(node, 'expression', node.text)
    } else if (ts.isTemplateExpression(node)) {
      const text = [node.head.text, ...node.templateSpans.map((s) => s.literal.text)].join(' ')
      if (hasWords(text)) add(node, 'expression', text)
    } else if (ts.isConditionalExpression(node)) {
      visitShown(node.whenTrue)
      visitShown(node.whenFalse)
    } else if (ts.isBinaryExpression(node)) {
      visitShown(node.right)
      if (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) visitShown(node.left)
    } else if (ts.isParenthesizedExpression(node)) {
      visitShown(node.expression)
    } else if (ts.isArrayLiteralExpression(node)) {
      node.elements.forEach(visitShown)
    }
  }
  const isToastCall = (node: ts.CallExpression) =>
    ts.isPropertyAccessExpression(node.expression) &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'toast'
  const isInsideToast = (node: ts.Node) => {
    for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
      if (ts.isCallExpression(n) && isToastCall(n)) return true
    }
    return false
  }
  let currentExported = false
  const retag = (before: number, kind: LiteralFinding['kind'], prefix = '', table?: string) => {
    // In a table or a helper, one lowercase token ('owner', 'sast') is an id or
    // a code, not a sentence or a label.
    const dropped = out
      .slice(before)
      .filter((f) => (kind === 'constant' || kind === 'return') && /^[a-z][^\s]*$/.test(f.text))
    for (const f of dropped) out.splice(out.indexOf(f), 1)
    for (let i = before; i < out.length; i++) {
      out[i].kind = kind
      if (table) {
        out[i].table = table
        out[i].exported = currentExported
      }
      if (prefix) out[i].text = `${prefix}${out[i].text}`.slice(0, 80)
    }
  }
  // Every string in a table of words: { all: 'All', comments: 'Comments' }.
  const visitTable = (node: ts.Expression, table: string, prefix = '') => {
    const e = unwrap(node)
    if (ts.isObjectLiteralExpression(e)) {
      for (const p of e.properties) {
        if (!ts.isPropertyAssignment(p)) continue
        const key = ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) ? p.name.text : ''
        visitTable(p.initializer, table, key ? `${key}: ` : '')
      }
    } else if (ts.isArrayLiteralExpression(e)) {
      // [key, 'English fallback'] pairs are catalog lookups, not screen text.
      const first = e.elements[0] && unwrap(e.elements[0])
      if (first && ts.isStringLiteral(first) && DICTIONARY_KEY.test(first.text)) return
      e.elements.forEach((el) => visitTable(el, table))
    } else {
      const before = out.length
      visitShown(e)
      retag(before, 'constant', prefix, table)
    }
  }
  const visitReturns = (fn: ts.Node) => {
    const body = (fn as ts.FunctionLikeDeclaration).body
    if (!body) return
    if (!ts.isBlock(body)) {
      const before = out.length
      visitShown(body)
      retag(before, 'return')
      return
    }
    const walk = (n: ts.Node) => {
      if (ts.isReturnStatement(n) && n.expression) {
        const before = out.length
        visitShown(n.expression)
        retag(before, 'return')
      }
      ts.forEachChild(n, walk)
    }
    walk(body)
  }
  const visit = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      WORD_TABLE_NAME.test(node.name.text)
    ) {
      const init = unwrap(node.initializer)
      const statement = node.parent.parent
      currentExported =
        ts.isVariableStatement(statement) &&
        !!statement.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
      if (ts.isObjectLiteralExpression(init) || ts.isArrayLiteralExpression(init))
        visitTable(init, node.name.text)
      else {
        const before = out.length
        visitShown(init)
        retag(before, 'constant', '', node.name.text)
      }
    }
    if (
      (ts.isFunctionDeclaration(node) && node.name && WORD_HELPER_NAME.test(node.name.text)) ||
      (ts.isVariableDeclaration(node) &&
        ts.isIdentifier(node.name) &&
        WORD_HELPER_NAME.test(node.name.text) &&
        node.initializer &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)))
    ) {
      visitReturns(ts.isVariableDeclaration(node) ? node.initializer! : node)
    }
    if (
      ts.isBindingElement(node) &&
      node.initializer &&
      ts.isIdentifier(node.name) &&
      (TEXT_ATTRIBUTES.has(node.name.text) || TEXT_PROPERTIES.has(node.name.text))
    ) {
      const before = out.length
      visitShown(node.initializer)
      retag(before, 'attribute', `${node.name.text} = `)
    }
    // getErrorMessage(error, 'Comment not saved'): the fallback is what people read.
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'getErrorMessage' &&
      node.arguments[1]
    ) {
      const before = out.length
      visitShown(node.arguments[1])
      retag(before, 'toast')
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      VALIDATION_METHODS.has(node.expression.name.text) &&
      isZodChain(node.expression.expression)
    ) {
      for (const arg of node.arguments) {
        const before = out.length
        if (ts.isStringLiteral(arg)) visitShown(arg)
        else if (ts.isObjectLiteralExpression(arg)) {
          for (const p of arg.properties) {
            if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'message')
              visitShown(p.initializer)
          }
        }
        retag(before, 'validation')
      }
    }
    if (ts.isJsxText(node)) {
      if (hasWords(node.text)) add(node, 'jsx-text', node.text)
    } else if (ts.isJsxAttribute(node) && node.initializer) {
      const name = node.name.getText(sf)
      if (TEXT_ATTRIBUTES.has(name)) {
        const init = node.initializer
        if (ts.isStringLiteral(init)) {
          if (hasWords(init.text)) add(init, 'attribute', `${name}="${init.text}"`)
        } else if (ts.isJsxExpression(init) && init.expression) {
          const before = out.length
          visitShown(init.expression)
          for (let i = before; i < out.length; i++) out[i].kind = 'attribute'
        }
      }
    } else if (
      ts.isPropertyAssignment(node) &&
      (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) &&
      TEXT_PROPERTIES.has(node.name.text) &&
      !isInsideToast(node)
    ) {
      const before = out.length
      visitShown(node.initializer)
      const owner = tableOwner(node)
      for (let i = before; i < out.length; i++) {
        out[i].kind = 'property'
        if (owner) {
          out[i].table = owner.name
          out[i].exported = owner.exported
        }
      }
    } else if (ts.isJsxExpression(node) && node.expression && !ts.isJsxAttribute(node.parent)) {
      visitShown(node.expression)
    } else if (ts.isCallExpression(node) && isToastCall(node)) {
      const [message, opts] = node.arguments
      if (message) {
        const before = out.length
        visitShown(message)
        for (let i = before; i < out.length; i++) out[i].kind = 'toast'
      }
      if (opts && ts.isObjectLiteralExpression(opts)) {
        for (const p of opts.properties) {
          if (
            ts.isPropertyAssignment(p) &&
            ts.isIdentifier(p.name) &&
            (p.name.text === 'description' || p.name.text === 'label')
          ) {
            visitShown(p.initializer)
          }
          if (
            ts.isPropertyAssignment(p) &&
            ts.isIdentifier(p.name) &&
            p.name.text === 'action' &&
            ts.isObjectLiteralExpression(p.initializer)
          ) {
            for (const a of p.initializer.properties) {
              if (
                ts.isPropertyAssignment(a) &&
                ts.isIdentifier(a.name) &&
                a.name.text === 'label'
              ) {
                visitShown(a.initializer)
              }
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out.sort((a, b) => (starts.get(a) ?? 0) - (starts.get(b) ?? 0))
}
