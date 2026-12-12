// @vitest-environment node
// Node's Blob reads as text like a browser's (jsdom's does not), and nothing
// here needs a document beyond the link the download clicks.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  FINDINGS_EXPORT_COLUMN_LABELS,
  downloadFindingsExport,
  withReadableCsvHeader,
} from '../export-findings'

const fetchMock = vi.fn()
const saved: Blob[] = []

beforeEach(() => {
  saved.length = 0
  vi.stubGlobal('fetch', fetchMock)
  vi.stubGlobal('document', { createElement: () => ({ click: () => {} }) })
  URL.createObjectURL = vi.fn((b: Blob | MediaSource) => {
    saved.push(b as Blob)
    return 'blob:x'
  })
  URL.revokeObjectURL = vi.fn()
})
afterEach(() => {
  fetchMock.mockReset()
  vi.unstubAllGlobals()
})

describe('withReadableCsvHeader', () => {
  const label = (c: string) =>
    ({ id: 'Finding ID', title: 'Title', is_in_kev: 'Known, exploited' })[c]

  it('rewrites the header row only and passes every row on untouched', async () => {
    const rows = '1,"a, ""quoted"" title",true\n2,\'=cmd,false\n'
    const out = await withReadableCsvHeader(new Blob([`id,title,is_in_kev\n${rows}`]), label)
    // A label with a comma is quoted; the rows are the same bytes.
    expect(await out.text()).toBe(`Finding ID,Title,"Known, exploited"\n${rows}`)
  })

  it('keeps the raw name of a column it has no word for', async () => {
    const out = await withReadableCsvHeader(new Blob(['id,brand_new\n1,x\n']), label)
    expect(await out.text()).toBe('Finding ID,brand_new\n1,x\n')
  })

  it('leaves a file alone whose first line is not a list of column names', async () => {
    for (const text of ['', 'no line break', '{"id":"1"}\n', 'Tiêu đề,id\n1,2\n']) {
      const out = await withReadableCsvHeader(new Blob([text]), label)
      expect(await out.text()).toBe(text)
    }
  })

  it('has a word for every column the API exports', () => {
    // The CSV header is FindingExportRow's json names, in field order.
    const go = readFileSync(
      join(
        __dirname,
        '../../../../../../server/internal/infra/http/handler/finding_export_handler.go'
      ),
      'utf8'
    )
    const struct = /type FindingExportRow struct \{([\s\S]*?)\n\}/.exec(go)?.[1] ?? ''
    const columns = [...struct.matchAll(/`json:"([a-z0-9_]+)"`/g)].map((m) => m[1])
    expect(columns.length).toBeGreaterThan(40)
    expect(Object.keys(FINDINGS_EXPORT_COLUMN_LABELS)).toEqual(columns)
  })
})

describe('downloadFindingsExport with column labels', () => {
  it('saves a CSV with the header in words, and never touches JSON', async () => {
    const columnLabel = (c: string) => (c === 'id' ? 'Finding ID' : undefined)
    fetchMock.mockResolvedValueOnce(new Response('id,title\n1,x\n', { status: 200 }))
    await downloadFindingsExport('/x?format=csv', 'csv', { columnLabel })
    expect(await saved[0].text()).toBe('Finding ID,title\n1,x\n')

    fetchMock.mockResolvedValueOnce(new Response('id,title\n', { status: 200 }))
    await downloadFindingsExport('/x?format=csv', 'csv')
    expect(await saved[1].text()).toBe('id,title\n')

    fetchMock.mockResolvedValueOnce(new Response('{"id":"1"}\n', { status: 200 }))
    await downloadFindingsExport('/x?format=ndjson', 'ndjson', { columnLabel })
    expect(await saved[2].text()).toBe('{"id":"1"}\n')
  })
})
