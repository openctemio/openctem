/**
 * How a text written by a person or an AI is read as Markdown: what stands
 * between angle brackets is characters, a line break stays a line break, and
 * nothing in the text is dropped silently.
 *
 * A remark plugin, so it runs before the sanitiser (lib/sanitize-markdown),
 * which still sees the finished tree.
 */

interface MdNode {
  type: string
  value?: string
  identifier?: string
  position?: { start: { offset?: number }; end: { offset?: number } }
  children?: MdNode[]
}

/** Parents whose children are blocks: raw HTML there needs a paragraph. */
const BLOCK_PARENTS: ReadonlySet<string> = new Set([
  'root',
  'blockquote',
  'listItem',
  'footnoteDefinition',
])

/**
 * The definitions the page shows nowhere: no link or footnote reads them, or
 * an earlier one of the same name answers for them.
 */
function unreadDefinitions(tree: MdNode): Set<MdNode> {
  const first = new Map<string, MdNode>()
  const all: MdNode[] = []
  const collect = (node: MdNode) => {
    if (node.type === 'definition' || node.type === 'footnoteDefinition') {
      all.push(node)
      const key = `${node.type} ${node.identifier}`
      if (!first.has(key)) first.set(key, node)
    }
    node.children?.forEach(collect)
  }
  collect(tree)

  const read = new Set<MdNode>()
  const markRead = (node: MdNode) => {
    const kind =
      node.type === 'linkReference' || node.type === 'imageReference'
        ? 'definition'
        : node.type === 'footnoteReference'
          ? 'footnoteDefinition'
          : undefined
    if (kind) {
      const target = first.get(`${kind} ${node.identifier}`)
      if (target && !read.has(target)) {
        read.add(target)
        // A footnote that is shown uses what it refers to in turn.
        target.children?.forEach(markRead)
      }
    }
    // A footnote counts only once something refers to it.
    if (node.type !== 'footnoteDefinition') node.children?.forEach(markRead)
  }
  markRead(tree)

  return new Set(all.filter((node) => !read.has(node)))
}

/** Text with its line ends turned into break nodes. */
function lines(value: string): MdNode[] {
  return value
    .split(/\r\n|\r|\n/)
    .flatMap((line, i) => [
      ...(i > 0 ? [{ type: 'break' }] : []),
      ...(line ? [{ type: 'text', value: line }] : []),
    ])
}

export function remarkWrittenText() {
  return (tree: MdNode, file: { value?: unknown }): void => {
    const source = String(file.value ?? '')
    const unread = unreadDefinitions(tree)

    const convert = (node: MdNode, parent: string): MdNode[] => {
      let text: string | undefined
      if (node.type === 'html') text = node.value
      else if (unread.has(node))
        text = source.slice(node.position?.start.offset, node.position?.end.offset)
      else if (node.type === 'text') return lines(node.value ?? '')

      if (text !== undefined) {
        return BLOCK_PARENTS.has(parent)
          ? [{ type: 'paragraph', children: lines(text) }]
          : lines(text)
      }
      if (node.children) {
        node.children = node.children.flatMap((child) => convert(child, node.type))
      }
      return [node]
    }

    tree.children = tree.children?.flatMap((child) => convert(child, tree.type))
  }
}
