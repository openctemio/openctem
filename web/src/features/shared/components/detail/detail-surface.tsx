'use client'

/**
 * Where a detail section is drawn: in a drawer (`sheet`) or on a record's
 * page (`page`). A section or a label/value list is written once and used in
 * both; the surface picks the look, so a page never mixes the drawer's
 * icon headings and stacked fields with its own flat sections and
 * label-beside-value rows (asset "How we found this", finding Details).
 *
 * `DetailSectionList` (the page's section list) sets `page`; a `DetailSheet`
 * sets `sheet` again for everything inside it, also when a page opens it.
 */

import * as React from 'react'

export type DetailSurface = 'sheet' | 'page'

const DetailSurfaceContext = React.createContext<DetailSurface>('sheet')

export function DetailSurfaceProvider({
  surface,
  children,
}: {
  surface: DetailSurface
  children: React.ReactNode
}) {
  return <DetailSurfaceContext.Provider value={surface}>{children}</DetailSurfaceContext.Provider>
}

export function useDetailSurface(): DetailSurface {
  return React.useContext(DetailSurfaceContext)
}
