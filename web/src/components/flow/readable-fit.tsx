'use client'

import * as React from 'react'
import {
  ControlButton,
  Controls,
  useNodesInitialized,
  useReactFlow,
  useStoreApi,
} from '@xyflow/react'
import { Maximize2 } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { readableFit, type FlowPadding } from './flow-zoom'

/** Clear of the zoom stack at the bottom left (its margin and 28 px buttons). */
export const CONTROLS_FIT_PADDING: FlowPadding = { top: 16, right: 16, bottom: 16, left: 56 }

/**
 * Fits the graph of the surrounding React Flow at a readable zoom
 * (`readableFit`): never below the zoom that keeps node text at the floor.
 * Call it with an animation duration in ms (0 for none); it returns false
 * when there was nothing to place (no nodes, or a hidden canvas).
 */
export function useReadableFit({
  padding = CONTROLS_FIT_PADDING,
  maxZoom = 1,
  nodeTextPx,
}: { padding?: FlowPadding; maxZoom?: number; nodeTextPx?: number } = {}) {
  const rf = useReactFlow()
  const store = useStoreApi()
  const { top, right, bottom, left } = padding
  return React.useCallback(
    (duration = 0): boolean => {
      const box = store.getState().domNode?.getBoundingClientRect()
      if (!box) return false
      const vp = readableFit(
        rf.getNodesBounds(rf.getNodes()),
        box,
        { top, right, bottom, left },
        { maxZoom, nodeTextPx }
      )
      if (!vp) return false
      void rf.setViewport(vp, { duration })
      return true
    },
    [rf, store, top, right, bottom, left, maxZoom, nodeTextPx]
  )
}

/** The zoom stack in the theme's colours (the library's are light only). */
const CONTROL_THEME = {
  '--xy-controls-button-background-color': 'var(--card)',
  '--xy-controls-button-background-color-hover': 'var(--muted)',
  '--xy-controls-button-color': 'var(--foreground)',
  '--xy-controls-button-color-hover': 'var(--foreground)',
  '--xy-controls-button-border-color': 'var(--border)',
} as React.CSSProperties

/**
 * Places the graph of the surrounding React Flow at a readable fit once its
 * nodes are measured (instead of the `fitView` prop, which may shrink text
 * to a few pixels).
 */
export function ReadableFitOnLoad({ padding }: { padding?: FlowPadding }) {
  const fit = useReadableFit({ padding })
  const initialized = useNodesInitialized()
  const placed = React.useRef(false)
  React.useLayoutEffect(() => {
    if (!initialized || placed.current) return
    placed.current = fit(0)
  }, [initialized, fit])
  return null
}

/**
 * The zoom stack of an editing canvas: zoom in, zoom out (the person may go
 * below the readable zoom), the interaction lock when asked, and "Fit view",
 * which fits at a readable zoom. With `fitOnLoad` the graph is placed the same
 * way once its nodes are measured.
 */
export function ReadableFitControls({
  showInteractive = false,
  fitOnLoad = false,
}: {
  showInteractive?: boolean
  fitOnLoad?: boolean
}) {
  const { t } = useTranslation()
  const fit = useReadableFit()
  const label = t('common.flow.fit', 'Fit view')
  return (
    <>
      {fitOnLoad && <ReadableFitOnLoad />}
      <Controls showFitView={false} showInteractive={showInteractive} style={CONTROL_THEME}>
        <ControlButton onClick={() => fit(200)} title={label} aria-label={label}>
          <Maximize2 aria-hidden />
        </ControlButton>
      </Controls>
    </>
  )
}
