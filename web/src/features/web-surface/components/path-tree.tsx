'use client'

/**
 * The path tree of a web origin, desktop form: one row per node (a path
 * segment), children loaded when a node opens, so a 5,000-endpoint origin
 * never ships its whole list. A header names the two count columns of every
 * row: the endpoints recorded under the node (after the filters) and the open
 * findings there, the count coloured by the worst one. A folder made only of
 * findings (a scanner requested a path no crawl recorded) shows 0 endpoints
 * and its findings. A node with no child is a file or an endpoint and has a
 * file icon. Out-of-scope nodes stay listed with a mark: a path exclusion
 * never hides a path.
 *
 * It follows the tree pattern: one tab stop (roving tabindex), arrows move,
 * Right opens or enters, Left closes or goes up, Enter and Space select,
 * Home and End jump. Rows have one fixed height, so nothing moves when a
 * level's counts arrive.
 */

import { useCallback, useRef, useState, type KeyboardEvent } from 'react'
import { Braces, ChevronRight, CircleSlash, File, Folder, Globe } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { SEVERITY_LEVELS } from '@/lib/severity'
import { SEVERITY_TEXT_COLORS, type SeverityLevel } from '@/lib/severity-colors'
import { cn } from '@/lib/utils'
import { BreakText } from '@/features/shared/components/break-text'
import { useWebPaths, type WebPathFolder } from '../api/use-web-paths'
import { pathTrail, type PathFilters } from '../lib/web-paths-url'

/** The severity levels a findings count is coloured by. */
const SEVERITIES = new Set<string>(SEVERITY_LEVELS)

/**
 * A count of open findings, in the colour of the worst one, with the full
 * sentence ("31 open findings, the worst high") for hover and screen readers.
 * The number says how many, the colour how bad; no bare dot to decode.
 */
export function FindingsCount({
  count,
  severity,
  className,
}: {
  count: number
  severity?: string
  className?: string
}) {
  const { t } = useTranslation()
  if (count <= 0) return null
  const level = severity && SEVERITIES.has(severity) ? (severity as SeverityLevel) : undefined
  const label = level
    ? t(
        'attackSurface.paths.findingsWorst',
        '{count, plural, one {# open finding, {severity}} other {# open findings, the worst {severity}}}',
        { count, severity: t(`attackSurface.paths.severity.${level}`, level) }
      )
    : t(
        'attackSurface.paths.findingsCount',
        '{count, plural, one {# open finding} other {# open findings}}',
        { count }
      )
  return (
    <span
      title={label}
      data-severity={level}
      className={cn(
        'font-medium tabular-nums',
        level ? SEVERITY_TEXT_COLORS[level] : 'text-foreground',
        className
      )}
    >
      <span aria-hidden>{count}</span>
      <span className="sr-only">{label}</span>
    </span>
  )
}

/** Width of one count column of the tree: its header and every row's cell. */
const COUNT_COL = 'w-16 shrink-0 text-end'

/**
 * The column header of the tree: what the two numbers of every row are. It
 * sits above the tree (outside the tree role), so each row stays one
 * treeitem; the numbers also carry their own sentence for screen readers.
 */
export function PathTreeColumns() {
  const { t } = useTranslation()
  return (
    <div
      data-slot="tree-columns"
      aria-hidden
      className="sticky top-0 z-10 flex h-8 items-center gap-2 border-b bg-card px-2 text-xs font-medium text-muted-foreground"
    >
      <span className="min-w-0 flex-1 truncate">{t('attackSurface.paths.col.path', 'Path')}</span>
      <span className={COUNT_COL}>{t('attackSurface.paths.col.endpoints', 'Endpoints')}</span>
      <span className={COUNT_COL}>{t('attackSurface.paths.col.findings', 'Findings')}</span>
    </div>
  )
}

/**
 * The site above the tree, whole: a long host wraps instead of losing its
 * middle, so the rows under it only need their path segments.
 */
export function PathTreeHost({ host }: { host: string }) {
  return (
    <div
      data-slot="tree-host"
      className="flex min-w-0 items-start gap-2 border-b px-2 py-2 text-sm font-medium"
      data-testid="path-tree-host"
    >
      <Globe aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
      <span className="min-w-0 font-mono [overflow-wrap:anywhere]" title={host}>
        <BreakText>{host}</BreakText>
      </span>
    </div>
  )
}

/** The counts at a row's end, in the columns of PathTreeColumns. */
export function NodeCounts({
  endpoints,
  findings,
  severity,
  outOfScope,
}: {
  endpoints: number
  findings: number
  severity?: string
  outOfScope: number
}) {
  const { t } = useTranslation()
  const endpointsLabel = t(
    'attackSurface.paths.endpointsCount',
    '{count, plural, one {# endpoint} other {# endpoints}}',
    { count: endpoints }
  )
  return (
    <span
      data-slot="node-counts"
      className="ms-auto flex shrink-0 items-center gap-2 text-xs tabular-nums"
    >
      {outOfScope > 0 && (
        <CircleSlash
          className="size-3.5 text-warning"
          role="img"
          aria-label={t('attackSurface.paths.outOfScopeCount', '{count} out of scope', {
            count: outOfScope,
          })}
        />
      )}
      <span
        className={cn(COUNT_COL, endpoints === 0 ? 'text-muted-foreground' : 'text-foreground')}
        title={endpointsLabel}
      >
        <span aria-hidden>{endpoints}</span>
        <span className="sr-only">{endpointsLabel}</span>
      </span>
      <span className={COUNT_COL}>
        <FindingsCount count={findings} severity={severity} />
      </span>
    </span>
  )
}

/**
 * A segment name that may be long: on a narrow pane it is cut in the middle,
 * so both its start and its end (an extension, an id suffix) stay readable;
 * the full name is the hover title and what a screen reader reads.
 */
export function SegmentName({ name, className }: { name: string; className?: string }) {
  const tailLen = name.length > 14 ? Math.min(8, Math.floor(name.length / 3)) : 0
  if (!tailLen) {
    return (
      <span className={cn('min-w-0 truncate', className)} title={name}>
        {name}
      </span>
    )
  }
  return (
    <span className={cn('flex min-w-0', className)} title={name}>
      <span className="min-w-0 truncate">{name.slice(0, -tailLen)}</span>
      <span className="shrink-0">{name.slice(-tailLen)}</span>
    </span>
  )
}

interface TreeProps {
  assetId: string
  filters: PathFilters
  selected: string
  onSelect: (path: string) => void
  /** The root row's totals (the origin as a whole). */
  rootLabel: string
  rootEndpoints: number
  rootFindings: number
  rootSeverity?: string
}

function moveFocus(
  tree: HTMLElement | null,
  from: HTMLElement,
  to: 'next' | 'prev' | 'first' | 'last'
) {
  if (!tree) return
  const items = Array.from(tree.querySelectorAll<HTMLElement>('[role="treeitem"]'))
  const i = items.indexOf(from)
  const target =
    to === 'first'
      ? items[0]
      : to === 'last'
        ? items[items.length - 1]
        : items[to === 'next' ? Math.min(i + 1, items.length - 1) : Math.max(i - 1, 0)]
  target?.focus()
}

export function PathTree({
  assetId,
  filters,
  selected,
  onSelect,
  rootLabel,
  rootEndpoints,
  rootFindings,
  rootSeverity,
}: TreeProps) {
  const { t } = useTranslation()
  const treeRef = useRef<HTMLUListElement>(null)
  // The selected node's ancestors start open, so a shared link shows its place.
  const [open, setOpen] = useState<Set<string>>(
    () => new Set(['/', ...pathTrail(selected).map((n) => n.path)])
  )
  const toggle = useCallback((path: string, next?: boolean) => {
    setOpen((prev) => {
      const s = new Set(prev)
      const want = next ?? !s.has(path)
      if (want) s.add(path)
      else s.delete(path)
      return s
    })
  }, [])

  const onKey = (
    e: KeyboardEvent<HTMLElement>,
    path: string,
    expandable: boolean,
    parent: string | null
  ) => {
    const el = e.currentTarget
    switch (e.key) {
      case 'ArrowDown':
        moveFocus(treeRef.current, el, 'next')
        break
      case 'ArrowUp':
        moveFocus(treeRef.current, el, 'prev')
        break
      case 'Home':
        moveFocus(treeRef.current, el, 'first')
        break
      case 'End':
        moveFocus(treeRef.current, el, 'last')
        break
      case 'ArrowRight':
        if (!expandable) return
        if (!open.has(path)) toggle(path, true)
        else moveFocus(treeRef.current, el, 'next')
        break
      case 'ArrowLeft':
        if (expandable && open.has(path)) toggle(path, false)
        else if (parent !== null)
          treeRef.current
            ?.querySelector<HTMLElement>(`[role="treeitem"][data-path="${CSS.escape(parent)}"]`)
            ?.focus()
        break
      case 'Enter':
      case ' ':
        onSelect(path)
        break
      default:
        return
    }
    e.preventDefault()
    e.stopPropagation()
  }

  return (
    <ul
      ref={treeRef}
      role="tree"
      aria-label={t('attackSurface.paths.treeLabel', 'Paths of this site')}
      className="min-w-0 py-1"
      data-testid="path-tree"
    >
      <li
        role="treeitem"
        aria-level={1}
        aria-expanded={open.has('/')}
        aria-selected={selected === '/'}
        data-path="/"
        tabIndex={selected === '/' ? 0 : -1}
        onKeyDown={(e) => onKey(e, '/', true, null)}
        className="outline-none"
      >
        <NodeRow
          depth={0}
          name={rootLabel}
          icon="root"
          expandable
          isOpen={open.has('/')}
          isSelected={selected === '/'}
          onToggle={() => toggle('/')}
          onSelect={() => onSelect('/')}
          endpoints={rootEndpoints}
          findings={rootFindings}
          severity={rootSeverity}
          outOfScope={0}
        />
        {open.has('/') && (
          <TreeLevel
            assetId={assetId}
            path="/"
            depth={1}
            filters={filters}
            selected={selected}
            open={open}
            onToggle={toggle}
            onSelect={onSelect}
            onKey={onKey}
          />
        )}
      </li>
    </ul>
  )
}

interface LevelProps {
  assetId: string
  path: string
  depth: number
  filters: PathFilters
  selected: string
  open: Set<string>
  onToggle: (path: string, next?: boolean) => void
  onSelect: (path: string) => void
  onKey: (
    e: KeyboardEvent<HTMLElement>,
    path: string,
    expandable: boolean,
    parent: string | null
  ) => void
}

function TreeLevel({
  assetId,
  path,
  depth,
  filters,
  selected,
  open,
  onToggle,
  onSelect,
  onKey,
}: LevelProps) {
  const { t } = useTranslation()
  const { data, error, isLoading } = useWebPaths(assetId, path, filters, { perPage: 0 })
  if (!data && isLoading) {
    return (
      <ul role="group" aria-busy="true">
        {[0, 1].map((i) => (
          <li
            key={i}
            className="flex h-8 items-center"
            style={{ paddingInlineStart: `${depth * 1}rem` }}
          >
            <Skeleton className="ms-7 h-3 w-24" />
          </li>
        ))}
      </ul>
    )
  }
  if (error && !data) {
    return (
      <p
        className="h-8 truncate text-xs text-muted-foreground"
        style={{ paddingInlineStart: `${depth + 1.75}rem` }}
      >
        {t('attackSurface.paths.levelFailed', 'Could not load this level.')}
      </p>
    )
  }
  const folders = data?.folders ?? []
  return (
    <ul role="group">
      {folders.map((f) => (
        <TreeNode
          key={f.path}
          folder={f}
          depth={depth}
          assetId={assetId}
          filters={filters}
          selected={selected}
          open={open}
          onToggle={onToggle}
          onSelect={onSelect}
          onKey={onKey}
          parent={path}
        />
      ))}
      {data?.folders_truncated && (
        <li
          className="flex h-8 items-center text-xs text-muted-foreground"
          style={{ paddingInlineStart: `${depth + 1.75}rem` }}
        >
          {t('attackSurface.paths.moreFolders', 'More paths: search to narrow')}
        </li>
      )}
    </ul>
  )
}

function TreeNode({
  folder,
  depth,
  parent,
  ...rest
}: Omit<LevelProps, 'path'> & { folder: WebPathFolder; parent: string }) {
  const { open, selected, onToggle, onSelect, onKey } = rest
  const isOpen = open.has(folder.path)
  const isSelected = selected === folder.path
  return (
    <li
      role="treeitem"
      aria-level={depth + 1}
      aria-expanded={folder.has_folders ? isOpen : undefined}
      aria-selected={isSelected}
      data-path={folder.path}
      tabIndex={isSelected ? 0 : -1}
      onKeyDown={(e) => onKey(e, folder.path, folder.has_folders, parent)}
      className="outline-none"
    >
      <NodeRow
        depth={depth}
        name={folder.name}
        icon={folder.param ? 'param' : folder.has_folders ? 'folder' : 'file'}
        expandable={folder.has_folders}
        isOpen={isOpen}
        isSelected={isSelected}
        onToggle={() => onToggle(folder.path)}
        onSelect={() => onSelect(folder.path)}
        endpoints={folder.endpoints}
        findings={folder.findings}
        severity={folder.top_severity}
        outOfScope={folder.out_of_scope}
      />
      {folder.has_folders && isOpen && <TreeLevel {...rest} path={folder.path} depth={depth + 1} />}
    </li>
  )
}

function NodeRow({
  depth,
  name,
  icon,
  expandable,
  isOpen,
  isSelected,
  onToggle,
  onSelect,
  endpoints,
  findings,
  severity,
  outOfScope,
}: {
  depth: number
  name: string
  icon: 'root' | 'folder' | 'param' | 'file'
  expandable: boolean
  isOpen: boolean
  isSelected: boolean
  onToggle: () => void
  onSelect: () => void
  endpoints: number
  findings: number
  severity?: string
  outOfScope: number
}) {
  const { t } = useTranslation()
  const Icon = icon === 'root' ? Globe : icon === 'param' ? Braces : icon === 'file' ? File : Folder
  return (
    // The row is a pointer target only; the treeitem holds focus and keys.
    <div
      onClick={onSelect}
      data-node-kind={icon}
      className={cn(
        'flex h-8 cursor-pointer items-center gap-1.5 rounded-md pe-2 text-sm',
        'hover:bg-muted [[role=treeitem]:focus-visible>&]:ring-2 [[role=treeitem]:focus-visible>&]:ring-ring',
        isSelected && 'bg-accent font-medium text-accent-foreground'
      )}
      style={{ paddingInlineStart: `${depth}rem` }}
    >
      {expandable ? (
        <button
          type="button"
          tabIndex={-1}
          aria-hidden
          onClick={(e) => {
            e.stopPropagation()
            onToggle()
          }}
          className="grid size-6 shrink-0 place-items-center rounded text-muted-foreground hover:text-foreground"
          title={
            isOpen
              ? t('attackSurface.paths.collapse', 'Close')
              : t('attackSurface.paths.expand', 'Open')
          }
        >
          <ChevronRight className={cn('size-3.5 transition-transform', isOpen && 'rotate-90')} />
        </button>
      ) : (
        <span aria-hidden className="size-6 shrink-0" />
      )}
      <Icon
        aria-hidden
        className={cn(
          'size-3.5 shrink-0',
          icon === 'param' ? 'text-primary' : 'text-muted-foreground'
        )}
      />
      {icon === 'param' && (
        <span className="sr-only">{t('attackSurface.paths.paramNode', 'Variable segment')} </span>
      )}
      <SegmentName name={name} className={cn(icon !== 'root' && 'font-mono text-dense')} />
      <NodeCounts
        endpoints={endpoints}
        findings={findings}
        severity={severity}
        outOfScope={outOfScope}
      />
    </div>
  )
}
