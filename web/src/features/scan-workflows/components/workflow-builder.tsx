'use client'

import { capabilityLabel } from '@/lib/capability-label'
import { isTempStepId } from '@/lib/utils'
import { useCallback, useMemo, useEffect, useState, useRef } from 'react'
import {
  ReactFlow,
  Background,
  BackgroundVariant,
  MiniMap,
  addEdge,
  useNodesState,
  useEdgesState,
  type Connection,
  type Edge,
  type EdgeTypes,
  type Node,
  type NodeTypes,
  type OnNodesChange,
  type OnEdgesChange,
  type OnConnect,
  type OnConnectEnd,
  applyNodeChanges,
  applyEdgeChanges,
  useReactFlow,
  useUpdateNodeInternals,
  useNodesInitialized,
  ReactFlowProvider,
  MarkerType,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'

import { toast } from 'sonner'
import { ScannerNode, StartNode, EndNode, type ScannerNodeData } from './scanner-node'
import type { ScanWorkflowStep, UIPosition } from '@/lib/api'
import { connectionMessageText, makeIsValidConnection } from '@/components/flow/connection-rules'
import { useTranslation } from '@/context/i18n-provider'
import { DataFlowEdge } from './data-flow-edge'
import { ReadableFitControls, useReadableFit } from '@/components/flow/readable-fit'
import { spreadColumns, spreadOverlapping } from '../lib/node-spacing'
import {
  EMPTY_TABLE,
  capabilityForStep,
  checkStepConnection,
  describeEdge,
  portTypeLabel,
  stepEdges,
  type CapabilityTable,
} from '../lib/capability-graph'

// ============================================
// TYPES
// ============================================

export interface AddNodeData {
  nodeType: string
  position: { x: number; y: number }
  label?: string
  capabilities?: string[]
  toolName?: string
  toolId?: string
  categoryColor?: string
}

export interface AvailableTool {
  name: string
  displayName: string
  capabilities?: string[]
}

export interface WorkflowBuilderProps {
  steps: ScanWorkflowStep[]
  availableTools?: AvailableTool[]
  // Initial positions for Start/End nodes (from workflow template)
  initialStartPosition?: UIPosition
  initialEndPosition?: UIPosition
  onStepsChange?: (steps: ScanWorkflowStep[]) => void
  onStepUpdate?: (stepId: string, updates: Partial<ScanWorkflowStep>) => void
  onNodePositionChange?: (stepId: string, position: UIPosition) => void
  // Callbacks for Start/End position changes
  onStartPositionChange?: (position: UIPosition) => void
  onEndPositionChange?: (position: UIPosition) => void
  onNodeDelete?: (stepId: string) => void
  onAddNode?: (data: AddNodeData) => void
  // The capability catalog: typed ports and adapters (GET /scans/stages)
  capabilityTable?: CapabilityTable
  // API graph-check messages per step key
  issuesByStep?: Record<string, string[]>
  // Warnings by step key: the step can be saved, but may not run now
  warningsByStep?: Record<string, string[]>
  // Insert the adapter capability between two steps that cannot be wired
  onInsertAdapter?: (sourceId: string, targetId: string, capability: string) => void
  // The selected step (for its settings panel), null when none
  onSelectionChange?: (stepId: string | null) => void
  readOnly?: boolean
  className?: string
}

type WorkflowNode = Node<ScannerNodeData | Record<string, unknown>, string>

// Special node IDs for start/end
const START_NODE_ID = '__start__'
const END_NODE_ID = '__end__'

// ============================================
// UTILITIES
// ============================================

// Layout constants
const NODE_WIDTH = 200
const NODE_HEIGHT = 80
const HORIZONTAL_GAP = 80
const VERTICAL_GAP = 40
/** The least room between columns of steps: a connection label (12 px text) fits in it. */
const COLUMN_GAP = 120
const START_X = 50
const START_Y = 100

/**
 * Calculate auto-layout positions for steps based on dependency graph.
 * Uses topological sort to determine levels (columns).
 */
function calculateAutoLayout(steps: ScanWorkflowStep[]): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>()

  if (steps.length === 0) return positions

  // Build dependency map: step_key -> step
  const stepsByKey = new Map<string, ScanWorkflowStep>()
  steps.forEach((step) => stepsByKey.set(step.step_key, step))

  // Calculate level (column) for each step using BFS
  const levels = new Map<string, number>()

  // Find root steps (no dependencies)
  const rootSteps = steps.filter((step) => !step.depends_on || step.depends_on.length === 0)

  // BFS to assign levels
  const queue: { stepKey: string; level: number }[] = []
  rootSteps.forEach((step) => {
    queue.push({ stepKey: step.step_key, level: 0 })
    levels.set(step.step_key, 0)
  })

  while (queue.length > 0) {
    const { stepKey, level } = queue.shift()!

    // Find steps that depend on this step
    steps.forEach((step) => {
      if (step.depends_on?.includes(stepKey)) {
        const currentLevel = levels.get(step.step_key)
        const newLevel = level + 1

        // Update level if this path is longer
        if (currentLevel === undefined || newLevel > currentLevel) {
          levels.set(step.step_key, newLevel)
          queue.push({ stepKey: step.step_key, level: newLevel })
        }
      }
    })
  }

  // Handle steps with no level assigned (orphans or cycles)
  steps.forEach((step) => {
    if (!levels.has(step.step_key)) {
      levels.set(step.step_key, 0)
    }
  })

  // Group steps by level
  const levelGroups = new Map<number, ScanWorkflowStep[]>()
  steps.forEach((step) => {
    const level = levels.get(step.step_key) || 0
    if (!levelGroups.has(level)) {
      levelGroups.set(level, [])
    }
    levelGroups.get(level)!.push(step)
  })

  // Calculate positions
  const maxLevel = Math.max(...Array.from(levels.values()), 0)

  levelGroups.forEach((stepsInLevel, level) => {
    const x = START_X + 100 + level * (NODE_WIDTH + HORIZONTAL_GAP)
    const totalHeight = stepsInLevel.length * NODE_HEIGHT + (stepsInLevel.length - 1) * VERTICAL_GAP
    const startY = START_Y + (maxLevel > 0 ? 0 : 0) - totalHeight / 2 + NODE_HEIGHT / 2

    stepsInLevel.forEach((step, index) => {
      const y = startY + index * (NODE_HEIGHT + VERTICAL_GAP)
      positions.set(step.id, { x, y: Math.max(START_Y, y) })
    })
  })

  return positions
}

// Structural edges (Start, End) in theme tokens; data edges are drawn by
// DataFlowEdge. No edge is animated: a dashed line is kept for meaning.
const START_STROKE = 'var(--success)'
const END_STROKE = 'var(--destructive)'
const DATA_STROKE = 'var(--info)'
const IDLE_STROKE = 'var(--muted-foreground)'

function arrow(color: string) {
  return { type: MarkerType.ArrowClosed, color, width: 20, height: 20 }
}

type Translate = ReturnType<typeof useTranslation>['t']

function stepsToEdges(steps: ScanWorkflowStep[], table: CapabilityTable, t: Translate): Edge[] {
  const edges: Edge[] = []

  // Find root nodes (steps with no dependencies)
  const rootSteps = steps.filter((step) => !step.depends_on || step.depends_on.length === 0)

  // Connect Start node to root steps
  rootSteps.forEach((step) => {
    edges.push({
      id: `${START_NODE_ID}-${step.id}`,
      source: START_NODE_ID,
      target: step.id,
      style: { stroke: START_STROKE },
      markerEnd: arrow(START_STROKE),
    })
  })

  // Step-to-step edges (depends_on), labelled with what they carry
  steps.forEach((step) => {
    for (const dependsOnKey of step.depends_on ?? []) {
      const sourceStep = steps.find((s) => s.step_key === dependsOnKey)
      if (!sourceStep) continue
      const description = describeEdge(table, sourceStep, step, t)
      const state = description?.flow.state ?? 'data'
      const color = state === 'invalid' ? END_STROKE : state === 'order' ? IDLE_STROKE : DATA_STROKE
      edges.push({
        id: `${sourceStep.id}-${step.id}`,
        source: sourceStep.id,
        target: step.id,
        type: 'dataFlow',
        data: { description },
        ...(description ? { ariaLabel: description.text } : {}),
        markerEnd: arrow(color),
      })
    }
  })

  // Find leaf nodes (steps that no other step depends on)
  const leafSteps = steps.filter((step) => {
    return !steps.some(
      (otherStep) => otherStep.depends_on && otherStep.depends_on.includes(step.step_key)
    )
  })

  // Connect leaf steps to End node
  leafSteps.forEach((step) => {
    edges.push({
      id: `${step.id}-${END_NODE_ID}`,
      source: step.id,
      target: END_NODE_ID,
      style: { stroke: END_STROKE },
      markerEnd: arrow(END_STROKE),
    })
  })

  // If no steps, connect Start directly to End
  if (steps.length === 0) {
    edges.push({
      id: `${START_NODE_ID}-${END_NODE_ID}`,
      source: START_NODE_ID,
      target: END_NODE_ID,
      style: { stroke: IDLE_STROKE },
      markerEnd: arrow(IDLE_STROKE),
    })
  }

  return edges
}

// ============================================
// INNER COMPONENT (needs ReactFlowProvider)
// ============================================

function WorkflowBuilderInner({
  steps,
  availableTools = [],
  initialStartPosition,
  initialEndPosition,
  // onStepsChange, // Unused
  onStepUpdate,
  onNodePositionChange,
  onStartPositionChange,
  onEndPositionChange,
  onNodeDelete,
  onAddNode,
  capabilityTable = EMPTY_TABLE,
  issuesByStep,
  warningsByStep,
  onInsertAdapter,
  onSelectionChange,
  readOnly = false,
  className,
}: WorkflowBuilderProps) {
  const { t } = useTranslation()
  const reactFlowWrapper = useRef<HTMLDivElement>(null)
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const { screenToFlowPosition, getNodes } = useReactFlow()
  // Every automatic fit is readable: never larger than life, never so small
  // that step text drops under 12 px (a larger workflow is panned instead).
  const fitReadable = useReadableFit()
  const nodesInitialized = useNodesInitialized()
  const spreadFor = useRef('')
  const updateNodeInternals = useUpdateNodeInternals()

  // Calculate default End node position based on steps (fallback if no saved position)
  const calculateDefaultEndPosition = (stepsData: ScanWorkflowStep[]) => {
    const autoPositions = calculateAutoLayout(stepsData)
    const allX = stepsData.map((s) => {
      const hasValidPosition = s.ui_position?.x !== undefined
      return hasValidPosition ? s.ui_position!.x : autoPositions.get(s.id)?.x || 200
    })
    const maxX = allX.length > 0 ? Math.max(...allX) : START_X + 100
    return { x: maxX + NODE_WIDTH + HORIZONTAL_GAP, y: START_Y + 50 }
  }

  // Store Start/End positions in state
  // Use saved positions from workflow template if available, otherwise calculate defaults
  const [startEndPositions, setStartEndPositions] = useState(() => ({
    start: initialStartPosition || { x: START_X, y: START_Y + 50 },
    end: initialEndPosition || calculateDefaultEndPosition(steps),
  }))

  // Build all nodes including Start/End
  const buildAllNodes = useCallback(
    (
      scannerNodes: WorkflowNode[],
      startPos: { x: number; y: number },
      endPos: { x: number; y: number }
    ): WorkflowNode[] => {
      const startNode: WorkflowNode = {
        id: START_NODE_ID,
        type: 'start',
        position: startPos,
        data: { label: t('scans.workflowForm.builder.start') },
        draggable: !readOnly,
        selectable: false,
        deletable: false,
      }

      const endNode: WorkflowNode = {
        id: END_NODE_ID,
        type: 'end',
        position: endPos,
        data: { label: t('scans.workflowForm.builder.end') },
        draggable: !readOnly,
        selectable: false,
        deletable: false,
      }

      return [startNode, ...scannerNodes, endNode]
    },
    [readOnly, t]
  )

  // Initialize nodes - just start/end, scanner nodes will be added by useEffect
  const initialNodes = useMemo(() => {
    return buildAllNodes([], startEndPositions.start, startEndPositions.end)
  }, [buildAllNodes, startEndPositions])

  // Port type names in the reader's language (the chips' titles).
  const portLabels = useMemo(
    () =>
      Object.fromEntries(
        Object.keys(capabilityTable.portLabels).map((k) => [
          k,
          portTypeLabel(capabilityTable, k, t),
        ])
      ),
    [capabilityTable, t]
  )

  const initialEdges = useMemo(
    () => stepsToEdges(steps, capabilityTable, t),
    [steps, capabilityTable, t]
  )

  const [nodes, setNodes] = useNodesState(initialNodes)
  const [edges, setEdges] = useEdgesState(initialEdges)

  // Sync nodes with steps data, availableTools, and callbacks
  // This is the single source of truth for node data updates
  useEffect(() => {
    setNodes((currentNodes) => {
      const currentStart = currentNodes.find((n) => n.id === START_NODE_ID)
      const currentEnd = currentNodes.find((n) => n.id === END_NODE_ID)

      const startPos = currentStart?.position || startEndPositions.start
      const endPos = currentEnd?.position || startEndPositions.end

      // Build scanner nodes from steps with full data
      const autoPositions = calculateAutoLayout(steps)
      const scannerNodes: WorkflowNode[] = steps.map((step) => {
        // Preserve current position if node exists, otherwise use saved or auto position
        const existingNode = currentNodes.find((n) => n.id === step.id)
        const hasValidPosition =
          step.ui_position?.x !== undefined && step.ui_position?.y !== undefined
        const autoPos = autoPositions.get(step.id) || { x: 200, y: START_Y }
        const position =
          existingNode?.position ||
          (hasValidPosition ? { x: step.ui_position!.x, y: step.ui_position!.y } : autoPos)

        // Build available steps for this node (exclude itself)
        const availableStepsForThis = steps
          .filter((s) => s.id !== step.id)
          .map((s) => ({ stepKey: s.step_key, name: s.name }))

        const capability = capabilityForStep(capabilityTable, step)
        const issues = issuesByStep?.[step.step_key] ?? []
        const warnings = warningsByStep?.[step.step_key] ?? []

        // Create a unique key based on data that should trigger re-render
        const dataKey = `${step.tool || ''}-${JSON.stringify(step.capabilities || [])}-${capability?.key ?? ''}-${issues.join('|')}-${warnings.join('|')}`

        return {
          id: step.id,
          type: 'scanner' as const,
          position,
          data: {
            // Include dataKey to force re-render when tool/capabilities change
            _dataKey: dataKey,
            label: step.name,
            description: step.description,
            tool: step.tool,
            toolDisplayName: step.tool,
            capabilities: step.capabilities,
            stepKey: step.step_key,
            // A saved step's key is fixed: run history refers to it.
            stepKeyLocked: !isTempStepId(step.id),
            timeout: step.timeout_seconds,
            dependsOn: step.depends_on,
            categoryColor: (step as ScanWorkflowStep & { category_color?: string }).category_color,
            availableTools: availableTools,
            availableSteps: availableStepsForThis,
            // The catalog's names are English: the dictionary names them.
            capabilityName: capability
              ? capabilityLabel(capability.key, t, capability.name)
              : undefined,
            capabilityTier: capability?.tier,
            inPorts: capability?.inPorts,
            outPorts: capability?.outPorts,
            portLabels: portLabels,
            issues,
            warnings,
            ...(issues.length > 0 ? { isValid: false, validationMessage: undefined } : {}),
            // A read-only view shows the values as text, not as inputs.
            readOnly,
            // Add callbacks if not readOnly
            ...(!readOnly && onStepUpdate
              ? {
                  onLabelChange: (label: string) => {
                    onStepUpdate(step.id, { name: label })
                  },
                  // The page derives the capability from the tool.
                  onToolChange: (tool: string) => {
                    onStepUpdate(step.id, { tool })
                  },
                  onDescriptionChange: (description: string) => {
                    onStepUpdate(step.id, { description })
                  },
                  onStepKeyChange: (step_key: string) => {
                    onStepUpdate(step.id, { step_key })
                  },
                  onTimeoutChange: (timeout_seconds: number) => {
                    onStepUpdate(step.id, { timeout_seconds })
                  },
                }
              : {}),
          },
          draggable: !readOnly,
          selectable: true,
        }
      })

      return buildAllNodes(scannerNodes, startPos, endPos)
    })

    setEdges(stepsToEdges(steps, capabilityTable, t))

    // Force update node internals to trigger re-render of node components
    // This is needed because ReactFlow caches node components and may not re-render when only data changes
    steps.forEach((step) => {
      updateNodeInternals(step.id)
    })
  }, [
    steps,
    availableTools,
    capabilityTable,
    portLabels,
    issuesByStep,
    warningsByStep,
    readOnly,
    onStepUpdate,
    setNodes,
    setEdges,
    buildAllNodes,
    startEndPositions,
    updateNodeInternals,
    t,
  ])

  // Set once the person pans or zooms: from then on the view is theirs.
  const viewMoved = useRef(false)

  // Step cards are taller than the layout assumes (tool, timeout and
  // capability rows): once they are measured, move overlapping cards down so
  // none is drawn over another, then fit the view to them. Once per set of
  // steps; a drag after that is the person's choice. The fit runs even when
  // nothing moved: steps that load after the canvas first drew were never
  // measured by its first fit, which then zoomed in on the start node and
  // left the steps past the edge (1440 px, 2026-11-26).
  useEffect(() => {
    if (!nodesInitialized) return
    const key = steps
      .map((s) => s.id)
      .sort()
      .join(',')
    if (!key || spreadFor.current === key) return
    spreadFor.current = key
    const measuredNodes = getNodes()
      .filter(
        (n) => (n.type === 'scanner' || n.type === 'end') && n.measured?.width && n.measured?.height
      )
      .map((n) => ({
        id: n.id,
        type: n.type,
        x: n.position.x,
        y: n.position.y,
        width: n.measured!.width!,
        height: n.measured!.height!,
      }))
    // Columns first (room for the connection labels between them), then
    // cards in the same column that overlap.
    const movedX = spreadColumns(measuredNodes, COLUMN_GAP)
    const movedY = spreadOverlapping(
      measuredNodes
        .filter((n) => n.type === 'scanner')
        .map((n) => ({ ...n, x: movedX.get(n.id) ?? n.x })),
      VERTICAL_GAP
    )
    if (movedX.size || movedY.size) {
      setNodes((current) =>
        current.map((n) =>
          movedX.has(n.id) || movedY.has(n.id)
            ? {
                ...n,
                position: {
                  x: movedX.get(n.id) ?? n.position.x,
                  y: movedY.get(n.id) ?? n.position.y,
                },
              }
            : n
        )
      )
    }
    if (!viewMoved.current) requestAnimationFrame(() => fitReadable())
  }, [nodesInitialized, steps, getNodes, setNodes, fitReadable])

  // The canvas fits its steps whenever its frame changes size (the tool
  // list loads beside it, the window or the sidebar changes) until the
  // person pans or zooms: fitting once on load left steps past the edge
  // when the frame narrowed afterwards.
  useEffect(() => {
    const el = reactFlowWrapper.current
    if (!el || typeof ResizeObserver === 'undefined') return
    let frame = 0
    const ro = new ResizeObserver(() => {
      if (viewMoved.current) return
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => fitReadable())
    })
    ro.observe(el)
    return () => {
      cancelAnimationFrame(frame)
      ro.disconnect()
    }
  }, [fitReadable])
  // A step card that changes size after the first fit (its text in another
  // language, its tool list arriving) refits the view, until the person
  // pans or zooms: a card grown after the fit ran past the tool list (1920
  // px vi, 2026-11-26).
  const sizeFitFrame = useRef(0)
  const fitOnResize = useCallback(() => {
    if (viewMoved.current) return
    cancelAnimationFrame(sizeFitFrame.current)
    sizeFitFrame.current = requestAnimationFrame(() => fitReadable())
  }, [fitReadable])
  useEffect(() => () => cancelAnimationFrame(sizeFitFrame.current), [])

  // A move with an event is the person's (a fit has none).
  const onMoveStart = useCallback((event: MouseEvent | TouchEvent | null) => {
    if (event) viewMoved.current = true
  }, [])

  // Define node types
  const nodeTypes: NodeTypes = useMemo(
    () => ({
      scanner: ScannerNode,
      start: StartNode,
      end: EndNode,
    }),
    []
  )

  const edgeTypes: EdgeTypes = useMemo(() => ({ dataFlow: DataFlowEdge }), [])

  // Handle node changes (position, selection, etc.)
  const onNodesChange: OnNodesChange<WorkflowNode> = useCallback(
    (changes) => {
      // Filter out changes for start/end nodes deletion
      const filteredChanges = changes.filter((change) => {
        if (change.type === 'remove') {
          return change.id !== START_NODE_ID && change.id !== END_NODE_ID
        }
        return true
      })

      setNodes((nds) => applyNodeChanges(filteredChanges, nds) as WorkflowNode[])
      // Once the person picks or drags a step, the view is theirs: a card
      // that grows while they edit it does not move the canvas.
      if (filteredChanges.some((c) => c.type === 'select' || (c.type === 'position' && c.dragging)))
        viewMoved.current = true
      else if (filteredChanges.some((c) => c.type === 'dimensions')) fitOnResize()

      // Handle position changes
      filteredChanges.forEach((change) => {
        if (change.type === 'position' && change.position && change.dragging === false) {
          // Save Start/End positions to state and notify parent
          if (change.id === START_NODE_ID) {
            const newPos = { x: change.position.x, y: change.position.y }
            setStartEndPositions((prev) => ({ ...prev, start: newPos }))
            onStartPositionChange?.(newPos)
          } else if (change.id === END_NODE_ID) {
            const newPos = { x: change.position.x, y: change.position.y }
            setStartEndPositions((prev) => ({ ...prev, end: newPos }))
            onEndPositionChange?.(newPos)
          } else if (onNodePositionChange && !readOnly) {
            // Notify parent of scanner node position changes
            onNodePositionChange(change.id, {
              x: change.position.x,
              y: change.position.y,
            })
          }
        }
      })

      // Handle node removal
      if (onNodeDelete && !readOnly) {
        filteredChanges.forEach((change) => {
          if (change.type === 'remove') {
            onNodeDelete(change.id)
          }
        })
      }
    },
    [
      setNodes,
      onNodePositionChange,
      onStartPositionChange,
      onEndPositionChange,
      onNodeDelete,
      readOnly,
      fitOnResize,
    ]
  )

  // Handle edge changes
  const onEdgesChange: OnEdgesChange = useCallback(
    (changes) => {
      if (!readOnly) {
        // Filter out changes for start/end edges
        const filteredChanges = changes.filter((change) => {
          if (change.type === 'remove') {
            const edge = edges.find((e) => e.id === change.id)
            if (edge) {
              return edge.source !== START_NODE_ID && edge.target !== END_NODE_ID
            }
          }
          return true
        })

        setEdges((eds) => applyEdgeChanges(filteredChanges, eds))

        // Handle edge removal - update depends_on
        filteredChanges.forEach((change) => {
          if (change.type === 'remove') {
            const edge = edges.find((e) => e.id === change.id)
            if (edge && edge.source !== START_NODE_ID && edge.target !== END_NODE_ID) {
              const sourceStep = steps.find((s) => s.id === edge.source)
              const targetStep = steps.find((s) => s.id === edge.target)

              if (sourceStep && targetStep && onStepUpdate) {
                // Use onStepUpdate to remove dependency
                onStepUpdate(targetStep.id, {
                  depends_on: (targetStep.depends_on || []).filter(
                    (d) => d !== sourceStep.step_key
                  ),
                })
              }
            }
          }
        })
      }
    },
    [setEdges, readOnly, edges, steps, onStepUpdate]
  )

  // Typed connections: a step-to-step edge must connect a port type the
  // source gives to one the target takes (affordance; the API validates
  // every save). Start/End edges are structural and always allowed.
  const connectionRule = useMemo(
    () =>
      makeIsValidConnection((source, target) => {
        if (source === END_NODE_ID || target === START_NODE_ID) {
          return {
            ok: false,
            reason: {
              key: 'scans.workflowForm.connect.startEnd',
              text: 'Start only leads into steps, and End only follows them.',
            },
          }
        }
        if (source === START_NODE_ID || target === END_NODE_ID) return { ok: true }
        return checkStepConnection(capabilityTable, steps, stepEdges(steps), source, target)
      }),
    [capabilityTable, steps]
  )

  // Explain a refused connection when the drag ends on a step, and offer the
  // adapter step that would connect the two.
  const onConnectEnd: OnConnectEnd = useCallback(
    (_event, state) => {
      if (readOnly || state.isValid !== false || !state.fromNode || !state.toNode) return
      const refusal = connectionRule.lastRefusal()
      if (!refusal) return
      const sourceId = state.fromNode.id
      const targetId = state.toNode.id
      const adapter = refusal.adapter
      toast.error(connectionMessageText(t, refusal.reason), {
        ...(adapter && onInsertAdapter
          ? {
              action: {
                label: t('scans.workflowForm.connect.insertStep'),
                onClick: () => onInsertAdapter(sourceId, targetId, adapter),
              },
            }
          : {}),
      })
    },
    [readOnly, connectionRule, onInsertAdapter, t]
  )

  // Handle new connections
  const onConnect: OnConnect = useCallback(
    (connection: Connection) => {
      if (!readOnly && connection.source && connection.target) {
        // Don't allow connecting from End or to Start
        if (connection.source === END_NODE_ID || connection.target === START_NODE_ID) {
          return
        }

        // Handle connection FROM Start node - make target a root node (clear depends_on)
        if (connection.source === START_NODE_ID) {
          const targetStep = steps.find((s) => s.id === connection.target)
          if (targetStep && onStepUpdate) {
            // Clear all dependencies to make it a root node
            // (edges from Start are auto-generated for root nodes)
            if (targetStep.depends_on && targetStep.depends_on.length > 0) {
              onStepUpdate(targetStep.id, { depends_on: [] })
            }
          }
          // Don't add edge manually - it will be auto-generated by stepsToEdges
          return
        }

        // Handle connection TO End node - no data update needed
        // (edges to End are auto-generated for leaf nodes)
        if (connection.target === END_NODE_ID) {
          // Don't add edge manually - it will be auto-generated by stepsToEdges
          return
        }

        // Normal step-to-step connection. A step without typed ports can be
        // wired, but only orders the two: say so.
        const verdict = checkStepConnection(
          capabilityTable,
          steps,
          stepEdges(steps),
          connection.source,
          connection.target
        )
        if (!verdict.ok) return
        if (verdict.warning) toast.warning(connectionMessageText(t, verdict.warning))
        // Drawn at once; the steps update below redraws it with its label.
        setEdges((eds) =>
          addEdge({ ...connection, type: 'dataFlow', markerEnd: arrow(DATA_STROKE) }, eds)
        )

        // Update depends_on for the target step
        const sourceStep = steps.find((s) => s.id === connection.source)
        const targetStep = steps.find((s) => s.id === connection.target)

        if (sourceStep && targetStep && onStepUpdate) {
          const currentDepsOn = targetStep.depends_on || []
          if (!currentDepsOn.includes(sourceStep.step_key)) {
            onStepUpdate(targetStep.id, {
              depends_on: [...currentDepsOn, sourceStep.step_key],
            })
          }
        }
      }
    },
    [setEdges, steps, onStepUpdate, readOnly, capabilityTable, t]
  )

  // Handle node selection (just for highlighting)
  const onNodeClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      // Don't select start/end nodes
      if (node.id === START_NODE_ID || node.id === END_NODE_ID) {
        return
      }
      setSelectedNodeId(node.id)
      onSelectionChange?.(node.id)
    },
    [onSelectionChange]
  )

  // Handle canvas click (deselect)
  const onPaneClick = useCallback(() => {
    setSelectedNodeId(null)
    onSelectionChange?.(null)
  }, [onSelectionChange])

  // Handle drag over (allow drop)
  const onDragOver = useCallback((event: React.DragEvent) => {
    event.preventDefault()
    event.dataTransfer.dropEffect = 'move'
  }, [])

  // Handle drop from palette
  const onDrop = useCallback(
    (event: React.DragEvent) => {
      event.preventDefault()

      if (readOnly || !onAddNode) return

      const nodeType = event.dataTransfer.getData('application/reactflow')
      if (!nodeType) return

      // Get additional data from drag
      const label = event.dataTransfer.getData('application/node-label') || undefined
      const capabilitiesJson = event.dataTransfer.getData('application/node-capabilities')
      const capabilities = capabilitiesJson ? JSON.parse(capabilitiesJson) : undefined
      const toolName = event.dataTransfer.getData('application/tool-name') || undefined
      const toolId = event.dataTransfer.getData('application/tool-id') || undefined
      const categoryColor = event.dataTransfer.getData('application/category-color') || undefined

      // Get the position where the node was dropped
      const position = screenToFlowPosition({
        x: event.clientX,
        y: event.clientY,
      })

      onAddNode({ nodeType, position, label, capabilities, toolName, toolId, categoryColor })
    },
    [readOnly, onAddNode, screenToFlowPosition]
  )

  // Handle delete key
  const onKeyDown = useCallback(
    (event: React.KeyboardEvent) => {
      if (readOnly) return

      // Don't delete node if user is typing in an input or textarea
      const target = event.target as HTMLElement
      const isEditing =
        target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable

      if (
        (event.key === 'Delete' || event.key === 'Backspace') &&
        !isEditing &&
        selectedNodeId &&
        selectedNodeId !== START_NODE_ID &&
        selectedNodeId !== END_NODE_ID &&
        onNodeDelete
      ) {
        event.preventDefault()
        onNodeDelete(selectedNodeId)
        setSelectedNodeId(null)
      }
    },
    [readOnly, selectedNodeId, onNodeDelete]
  )

  // MiniMap node color based on node type
  const nodeColor = useCallback((node: Node) => {
    if (node.type === 'start') return START_STROKE
    if (node.type === 'end') return END_STROKE
    return IDLE_STROKE
  }, [])

  return (
    <div
      ref={reactFlowWrapper}
      className={`h-full w-full ${className || ''}`}
      onKeyDown={onKeyDown}
      tabIndex={0}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onConnect={onConnect}
        onConnectEnd={onConnectEnd}
        isValidConnection={connectionRule.isValidConnection}
        onNodeClick={onNodeClick}
        onPaneClick={onPaneClick}
        onDragOver={onDragOver}
        onDrop={onDrop}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onMoveStart={onMoveStart}
        minZoom={0.1}
        maxZoom={2}
        className="bg-background"
        nodesDraggable={!readOnly}
        nodesConnectable={!readOnly}
        elementsSelectable={!readOnly}
        deleteKeyCode={readOnly ? null : ['Delete', 'Backspace']}
        proOptions={{ hideAttribution: true }}
        defaultEdgeOptions={{
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 20,
            height: 20,
          },
        }}
      >
        <Background variant={BackgroundVariant.Dots} gap={16} size={1} color="#d1d5db" />
        <ReadableFitControls showInteractive={!readOnly} />
        {/* Below 1536 px the canvas beside its tool list is too narrow: the
            minimap covered the steps it maps (1440 px, 2026-11-26). */}
        <MiniMap nodeColor={nodeColor} zoomable pannable className="max-2xl:hidden" />
      </ReactFlow>
    </div>
  )
}

// ============================================
// EXPORTED COMPONENT (with Provider)
// ============================================

export function WorkflowBuilder(props: WorkflowBuilderProps) {
  return (
    <ReactFlowProvider>
      <WorkflowBuilderInner {...props} />
    </ReactFlowProvider>
  )
}
