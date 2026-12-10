'use client'

import { TAG_SWATCH_CLASS, tagColorForName } from '@/lib/tag-colors'
import { memo, useState, useCallback, useMemo, useEffect } from 'react'
import { Handle, Position, type NodeProps, type Node } from '@xyflow/react'
import { Radar, Play, Flag, Link2, AlertTriangle } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Badge } from '@/components/ui/badge'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { CapabilityBadgeList } from '@/components/capability-badge'
import { PortChips, TypedHandle } from '@/components/flow/typed-handle'
import { capabilityLabel } from '@/lib/capability-label'
import { formatDuration } from '@/lib/format-metric'
import { KeyValueList } from '@/features/shared/components/text-layout'

// =============================================================================
// UTILITIES
// =============================================================================

/** The timeout in seconds as a short duration ("1h", "1h 30m", "45s"). */
function formatTimeout(seconds: number): string {
  return formatDuration(seconds, { from: 's', parts: 2 })
}

/**
 * The step timeout, stored in seconds. At rest the field shows the duration
 * ("1h 30m"); while it has the focus it shows the seconds to edit, with the
 * unit beside it. One value on screen at a time.
 */
function TimeoutInput({
  seconds,
  onChange,
  ariaLabel,
  unit,
}: {
  seconds: number
  onChange: (seconds: number) => void
  ariaLabel: string
  unit: string
}) {
  const [draft, setDraft] = useState<string | null>(null)
  const editing = draft !== null
  return (
    <div className="flex items-center gap-1.5">
      <Input
        type="text"
        inputMode="numeric"
        value={editing ? draft : formatTimeout(seconds)}
        onFocus={() => setDraft(String(seconds))}
        onBlur={() => setDraft(null)}
        onChange={(e) => {
          const text = e.target.value.replace(/[^0-9]/g, '')
          setDraft(text)
          const n = parseInt(text, 10)
          if (n >= 60 && n <= 86400) onChange(n)
        }}
        aria-label={ariaLabel}
        className="h-6 px-1.5 text-xs flex-1 border-border tabular-nums"
      />
      {editing && <span className="shrink-0 text-xs text-muted-foreground">{unit}</span>}
    </div>
  )
}

// =============================================================================
// SCANNER NODE - Main workflow step node with full inline editing
// =============================================================================

export type ScannerNodeData = {
  label: string
  description?: string
  tool?: string
  toolDisplayName?: string
  capabilities?: string[]
  stepKey?: string
  /** The key cannot change (a saved step). */
  stepKeyLocked?: boolean
  timeout?: number
  dependsOn?: string[]
  // Category info from tool
  categoryIcon?: string
  categoryColor?: string
  // Validation state - steps without tool AND without capabilities are invalid
  isValid?: boolean
  validationMessage?: string
  // Available tools for selection (with capabilities for auto-setting)
  availableTools?: Array<{ name: string; displayName: string; capabilities?: string[] }>
  // Available steps for dependencies (other steps in the workflow)
  availableSteps?: Array<{ stepKey: string; name: string }>
  // The capability contract the step runs (GET /scans/stages): its typed
  // ports. Absent for a step the catalog cannot place (no typed ports).
  capabilityName?: string
  capabilityTier?: string
  inPorts?: string[]
  outPorts?: string[]
  portLabels?: Record<string, string>
  // Problems the API's graph check reports for this step
  issues?: string[]
  // Warnings for this step (it may not run now, e.g. no sensor offers its tool)
  warnings?: string[]
  /** A read-only view: values are shown as text, not as inputs. */
  readOnly?: boolean
  // Callbacks for inline editing
  onLabelChange?: (label: string) => void
  onToolChange?: (tool: string) => void
  onDescriptionChange?: (description: string) => void
  onStepKeyChange?: (stepKey: string) => void
  onTimeoutChange?: (timeout: number) => void
}

export type ScannerNode = Node<ScannerNodeData, 'scanner'>

function ScannerNodeComponent({ data, selected }: NodeProps<ScannerNode>) {
  const { t } = useTranslation()
  const swatch = tagColorForName(data.categoryColor)

  // Validation: step must have either a tool or capabilities
  // If isValid is explicitly set, use it; otherwise calculate based on tool/capabilities
  const hasToolOrCapabilities = !!(data.tool || (data.capabilities && data.capabilities.length > 0))
  const isValid = data.isValid !== undefined ? data.isValid : hasToolOrCapabilities
  const validationMessage =
    data.validationMessage ||
    (!hasToolOrCapabilities ? t('workflowStages.node.requiresScanner') : '')

  // Local state for controlled inputs
  const [localLabel, setLocalLabel] = useState(data.label)
  const [localDescription, setLocalDescription] = useState(data.description || '')
  const [localTimeout, setLocalTimeout] = useState(data.timeout || 3600)
  const [localStepKey, setLocalStepKey] = useState(data.stepKey || '')
  const [localCapabilities, setLocalCapabilities] = useState<string[]>(data.capabilities || [])
  const [showDescription, setShowDescription] = useState(!!data.description)

  // Sync local state when data changes from outside
  useEffect(() => {
    setLocalLabel(data.label)
  }, [data.label])

  useEffect(() => {
    setLocalDescription(data.description || '')
    setShowDescription(!!data.description)
  }, [data.description])

  useEffect(() => {
    setLocalTimeout(data.timeout || 3600)
  }, [data.timeout])

  useEffect(() => {
    setLocalStepKey(data.stepKey || '')
  }, [data.stepKey])

  // Sync capabilities when data changes (e.g., when tool is changed)
  // Use JSON.stringify to detect array content changes (not just reference)
  const capabilitiesJson = JSON.stringify(data.capabilities || [])
  useEffect(() => {
    setLocalCapabilities(data.capabilities || [])
  }, [capabilitiesJson, data.capabilities])

  // Renaming a step never changes its key: other steps and run history
  // refer to the key.
  const handleLabelChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const newLabel = e.target.value
      setLocalLabel(newLabel)
      data.onLabelChange?.(newLabel)
    },
    [data]
  )

  const handleStepKeyChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      if (data.stepKeyLocked) return
      const newKey = e.target.value
      setLocalStepKey(newKey)
      data.onStepKeyChange?.(newKey)
    },
    [data]
  )

  const handleToolChange = useCallback(
    (value: string) => {
      const toolName = value === '__none__' ? '' : value
      data.onToolChange?.(toolName)
    },
    [data]
  )

  const handleDescriptionChange = useCallback(
    (e: React.ChangeEvent<HTMLTextAreaElement>) => {
      const newDesc = e.target.value
      setLocalDescription(newDesc)
      data.onDescriptionChange?.(newDesc)
    },
    [data]
  )

  const handleTimeoutChange = useCallback(
    (timeout: number) => {
      setLocalTimeout(timeout)
      data.onTimeoutChange?.(timeout)
    },
    [data]
  )

  const toolText =
    data.toolDisplayName ||
    data.tool ||
    (data.capabilityName ? t('workflowStages.node.anyTool') : t('workflowStages.node.noScanner'))

  // Get display names for dependencies (read-only, managed via drag-drop arrows)
  const dependencyLabels = useMemo(() => {
    return (data.dependsOn || []).map((key) => {
      const step = data.availableSteps?.find((s) => s.stepKey === key)
      return step?.name || key
    })
  }, [data.dependsOn, data.availableSteps])

  return (
    <div
      className={cn(
        'rounded-xl shadow-sm border w-[280px] overflow-hidden transition-all',
        'bg-card',
        // Show red border when invalid
        !isValid ? 'border-destructive' : 'border-border',
        selected ? 'shadow-lg ring-2 ring-primary ring-offset-2' : 'hover:shadow-md'
      )}
    >
      {/* Target Handle: the step's typed input ports */}
      <TypedHandle
        type="target"
        ports={data.inPorts ?? []}
        label={t('workflowStages.node.takes')}
      />

      {/* Header with icon and name */}
      <div
        className={cn(
          'px-3 py-2 border-b',
          !isValid ? 'border-destructive/40 bg-destructive/10' : 'border-border'
        )}
      >
        <div className="flex items-center gap-2">
          <div
            className={cn(
              'relative h-7 w-7 rounded-lg flex items-center justify-center flex-shrink-0',
              !isValid ? 'bg-destructive/10' : 'bg-muted'
            )}
          >
            {isValid && (
              <span
                aria-hidden
                className={cn(
                  'absolute -right-0.5 -top-0.5 size-2 rounded-full ring-2 ring-card',
                  TAG_SWATCH_CLASS[swatch]
                )}
              />
            )}
            {!isValid ? (
              <AlertTriangle className="h-3.5 w-3.5 text-destructive" />
            ) : (
              <Radar className="h-3.5 w-3.5 text-muted-foreground" />
            )}
          </div>
          {data.readOnly ? (
            <span className="min-w-0 truncate text-sm font-medium" title={localLabel}>
              {localLabel}
            </span>
          ) : (
            <Input
              value={localLabel}
              onChange={handleLabelChange}
              className="h-7 px-1.5 text-sm font-medium border-0 bg-transparent focus-visible:ring-0 focus-visible:ring-offset-0 p-0"
              placeholder={t('workflowStages.node.stepName')}
              aria-label={t('workflowStages.node.stepName')}
            />
          )}
        </div>
      </div>

      {/* Body: the step's settings, each with its visible label */}
      <div className="px-3 py-2 space-y-2">
        {/* Label beside value even in the 280 px card: the labels are short. */}
        <KeyValueList
          size="meta"
          className="grid-cols-[auto_minmax(0,1fr)] items-center gap-x-2 gap-y-1.5 sm:gap-y-1.5"
          items={[
            {
              key: 'key',
              label: t('workflowStages.node.key'),
              value: (
                <>
                  {data.readOnly ? (
                    <span className="block truncate font-mono" translate="no" title={localStepKey}>
                      {localStepKey}
                    </span>
                  ) : (
                    <Input
                      value={localStepKey}
                      onChange={handleStepKeyChange}
                      readOnly={data.stepKeyLocked}
                      aria-label={t('workflowStages.node.stepKeyAria')}
                      title={data.stepKeyLocked ? t('workflowStages.node.keyLocked') : undefined}
                      className="h-5 px-1 text-xs font-mono border-dashed border-border bg-muted focus-visible:ring-0"
                      placeholder={t('workflowStages.node.keyPlaceholder')}
                    />
                  )}
                </>
              ),
            },
            {
              key: 'tool',
              label: t('workflowStages.node.tool'),
              value: (
                <>
                  {data.readOnly ? (
                    <span className="block truncate">{toolText}</span>
                  ) : (
                    <Select value={data.tool || '__none__'} onValueChange={handleToolChange}>
                      <SelectTrigger
                        aria-label={t('workflowStages.node.scannerAria')}
                        className={cn(
                          'h-7 text-xs bg-muted',
                          !isValid ? 'border-destructive' : 'border-border'
                        )}
                      >
                        <SelectValue placeholder={t('workflowStages.node.selectScanner')}>
                          {toolText}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent position="popper" className="max-h-60">
                        <SelectItem value="__none__">
                          <span className="text-muted-foreground">
                            {t('workflowStages.node.noScanner')}
                          </span>
                        </SelectItem>
                        {data.availableTools?.map((tool) => (
                          <SelectItem key={tool.name} value={tool.name}>
                            {tool.displayName}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                </>
              ),
            },
            {
              key: 'timeout',
              label: t('workflowStages.node.timeout'),
              value: (
                <>
                  {data.readOnly ? (
                    <span className="tabular-nums">{formatTimeout(localTimeout)}</span>
                  ) : (
                    <TimeoutInput
                      seconds={localTimeout}
                      onChange={handleTimeoutChange}
                      ariaLabel={t('workflowStages.node.timeoutAria')}
                      unit={t('workflowStages.node.secondsUnit')}
                    />
                  )}
                </>
              ),
            },
          ]}
        />

        {/* Validation Warning */}
        {!isValid && validationMessage && (
          <div className="flex items-center gap-1.5 text-xs text-destructive">
            <AlertTriangle className="h-3 w-3 shrink-0" />
            <span>{validationMessage}</span>
          </div>
        )}

        {/* Capability contract: typed ports (what may be wired in and out) */}
        {data.capabilityName ? (
          <div className="space-y-1 rounded-md border border-dashed px-1.5 py-1">
            <div className="flex items-center gap-1 text-xs font-medium">
              <span className="truncate">{capabilityLabel(data.capabilityName, t)}</span>
            </div>
            <PortChips
              label={t('workflowStages.node.takesLower')}
              ports={data.inPorts ?? []}
              labels={data.portLabels}
            />
            <PortChips
              label={t('workflowStages.node.givesLower')}
              ports={data.outPorts ?? []}
              labels={data.portLabels}
            />
          </div>
        ) : (
          (data.tool || localCapabilities.length > 0) && (
            <p className="text-xs text-muted-foreground">{t('workflowStages.node.noPorts')}</p>
          )
        )}

        {(data.warnings ?? []).map((msg) => (
          <div key={msg} className="flex items-start gap-1.5 text-xs text-warning" role="status">
            <AlertTriangle className="mt-px h-3 w-3 shrink-0" />
            <span className="break-words">{msg}</span>
          </div>
        ))}

        {/* Graph check issues (from the API) */}
        {(data.issues ?? []).map((msg) => (
          <div key={msg} className="flex items-start gap-1.5 text-xs text-destructive" role="alert">
            <AlertTriangle className="mt-px h-3 w-3 shrink-0" />
            <span className="break-words">{msg}</span>
          </div>
        ))}

        {/* Capabilities (read-only, derived from selected tool) */}
        {localCapabilities.length > 0 && (
          <CapabilityBadgeList capabilities={localCapabilities} size="sm" />
        )}

        {/* Dependencies (read-only, managed via drag-drop arrows) */}
        {dependencyLabels.length > 0 && (
          <div className="flex flex-wrap gap-1 items-center">
            <Link2 className="h-3 w-3 text-muted-foreground shrink-0" />
            {dependencyLabels.map((label, i) => (
              // A step's name is the workflow's own text, not catalog copy.
              <Badge
                key={data.dependsOn?.[i] || i}
                variant="outline"
                translate="no"
                className="text-xs px-1 py-0"
              >
                {label}
              </Badge>
            ))}
          </div>
        )}

        {/* Description: text in a read-only view, else a toggle and a textarea */}
        {data.readOnly ? (
          localDescription && (
            <p className="text-xs text-muted-foreground whitespace-pre-wrap break-words">
              {localDescription}
            </p>
          )
        ) : !showDescription ? (
          <button
            type="button"
            onClick={() => setShowDescription(true)}
            className="text-xs text-muted-foreground hover:text-foreground"
          >
            + {t('workflowStages.node.addDescription')}
          </button>
        ) : (
          <Textarea
            value={localDescription}
            onChange={handleDescriptionChange}
            placeholder={t('workflowStages.node.descriptionPlaceholder')}
            aria-label={t('workflowStages.node.descriptionAria')}
            rows={2}
            className="text-xs resize-none border-border"
          />
        )}
      </div>

      {/* Source Handle: the step's typed output ports */}
      <TypedHandle
        type="source"
        ports={data.outPorts ?? []}
        label={t('workflowStages.node.gives')}
      />
    </div>
  )
}

// Note: Not using memo() here because ReactFlow's internal caching can prevent
// re-renders when node data changes (e.g., when tool/capabilities are updated inline).
// The component uses local state synced via useEffect to handle data updates.
export const ScannerNode = ScannerNodeComponent

// =============================================================================
// START NODE - Entry point of the workflow
// =============================================================================

export type StartNodeData = {
  label?: string
}

export type StartNode = Node<StartNodeData, 'start'>

function StartNodeComponent({ selected }: NodeProps<StartNode>) {
  return (
    <div
      className={cn(
        'bg-success/10 rounded-full w-12 h-12 flex items-center justify-center border-2 border-success shadow-sm transition-all',
        selected ? 'shadow-md ring-2 ring-primary ring-offset-1' : 'hover:shadow-md'
      )}
    >
      <Play className="h-5 w-5 text-success ms-0.5" />

      {/* Source Handle only - Start nodes connect forward */}
      <Handle
        type="source"
        position={Position.Right}
        className="!w-2.5 !h-2.5 !bg-success !border-2 !border-card !-right-1"
      />
    </div>
  )
}

export const StartNode = memo(StartNodeComponent)

// =============================================================================
// END NODE - Exit point of the workflow
// =============================================================================

export type EndNodeData = {
  label?: string
}

export type EndNode = Node<EndNodeData, 'end'>

function EndNodeComponent({ selected }: NodeProps<EndNode>) {
  return (
    <div
      className={cn(
        'bg-destructive/10 rounded-full w-12 h-12 flex items-center justify-center border-2 border-destructive shadow-sm transition-all',
        selected ? 'shadow-md ring-2 ring-primary ring-offset-1' : 'hover:shadow-md'
      )}
    >
      <Flag className="h-5 w-5 text-destructive" />

      {/* Target Handle only - End nodes receive connections */}
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2.5 !h-2.5 !bg-destructive !border-2 !border-card !-left-1"
      />
    </div>
  )
}

export const EndNode = memo(EndNodeComponent)
