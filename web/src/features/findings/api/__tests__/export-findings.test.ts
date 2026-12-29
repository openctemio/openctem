import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { downloadFindingsExport, exportTruncated } from '../export-findings'
import { ApiClientError } from '@/lib/api/error-handler'

const fetchMock = vi.fn()

// jsdom's Blob has no text(), which every browser has.
Blob.prototype.text ??= function (this: Blob) {
  return new Promise((done, failed) => {
    const reader = new FileReader()
    reader.onload = () => done(String(reader.result))
    reader.onerror = () => failed(reader.error)
    reader.readAsText(this)
  })
}

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  URL.createObjectURL = vi.fn(() => 'blob:x')
  URL.revokeObjectURL = vi.fn()
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
})
afterEach(() => {
  fetchMock.mockReset()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('downloadFindingsExport', () => {
  it('saves the file and reports the cap the API stated', async () => {
    fetchMock.mockResolvedValue(
      new Response('id,title\n', {
        status: 200,
        headers: {
          'Content-Type': 'text/csv',
          'Content-Disposition': 'attachment; filename="findings-x.csv"',
          'X-Export-Max-Rows': '10000',
        },
      })
    )
    const res = await downloadFindingsExport('/api/v1/findings/export?format=csv', 'csv')
    expect(res).toEqual({ filename: 'findings-x.csv', maxRows: 10000, full: false })
    expect(fetchMock.mock.calls[0][1]).toEqual({ credentials: 'include' })
  })

  it('says in the file name that the file is as long as one export may be', async () => {
    const answer = (rows: string[]) =>
      new Response(['id,title', ...rows, ''].join('\n'), {
        status: 200,
        headers: {
          'Content-Disposition': 'attachment; filename="findings-x.csv"',
          'X-Export-Max-Rows': '3',
        },
      })
    // A quoted title may hold line breaks and quotes: that is one finding.
    fetchMock.mockResolvedValue(answer(['1,"two\nlines ""a"""', '2,b']))
    expect(await downloadFindingsExport('/x', 'csv')).toMatchObject({
      filename: 'findings-x.csv',
      full: false,
    })
    fetchMock.mockResolvedValue(answer(['1,"two\nlines"', '2,b', '3,c']))
    expect(await downloadFindingsExport('/x', 'csv')).toMatchObject({
      filename: 'findings-x-first-3.csv',
      full: true,
    })
  })

  it('turns a refusal into an ApiClientError with its details', async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: 'FORBIDDEN',
            message: 'forbidden',
            details: { missing_permissions: ['findings:export'] },
            request_id: 'req-1',
          },
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } }
      )
    )
    const err = await downloadFindingsExport('/x', 'csv').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiClientError)
    expect(err).toMatchObject({
      statusCode: 403,
      code: 'FORBIDDEN',
      details: { missing_permissions: ['findings:export'] },
      requestId: 'req-1',
    })
  })
})

describe('exportTruncated', () => {
  it('compares the list total with the cap', () => {
    expect(exportTruncated(25000, 10000)).toBe(true)
    expect(exportTruncated(10000, 10000)).toBe(false)
    expect(exportTruncated(undefined, 10000)).toBe(false)
    expect(exportTruncated(25000, undefined)).toBe(false)
    // A list that stopped counting at the export's own cap holds more than it.
    expect(exportTruncated(10000, 10000, true)).toBe(true)
  })
})
