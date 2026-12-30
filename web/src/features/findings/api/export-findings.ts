/**
 * Findings export. The API streams every finding the list's filter selects
 * (GET /api/v1/findings/export, findings:export, scoped like the list, at most
 * X-Export-Max-Rows rows, one export per user at a time); the browser only
 * saves the file. There is no client-side fallback: without the permission
 * the console offers no export.
 */

import { getApiBaseUrl } from '@/lib/api/client'
import { ApiClientError } from '@/lib/api/error-handler'

/** Header with the most rows one export holds. */
export const FINDINGS_EXPORT_MAX_ROWS_HEADER = 'X-Export-Max-Rows'

export interface FindingsExportResult {
  filename: string
  /** The cap the API applied, when it said (compare with the list total). */
  maxRows?: number
  /** CSV only: the file holds as many findings as one export may, so more may match. */
  full: boolean
}

/** The API's refusal as an ApiClientError (code, status, details, request id). */
export async function exportError(res: Response): Promise<ApiClientError> {
  let code = `HTTP_${res.status}`
  let message = res.statusText || `Export failed (${res.status})`
  let details: Record<string, unknown> | undefined
  let requestId = res.headers.get('x-request-id') ?? undefined
  try {
    const body = (await res.json()) as {
      code?: unknown
      error?: unknown
      message?: unknown
      details?: unknown
      request_id?: unknown
    }
    const inner =
      body.error && typeof body.error === 'object'
        ? (body.error as typeof body)
        : (body as typeof body)
    if (typeof inner.code === 'string') code = inner.code
    else if (typeof body.error === 'string') code = body.error
    if (typeof inner.message === 'string' && inner.message) message = inner.message
    if (inner.details && typeof inner.details === 'object')
      details = inner.details as Record<string, unknown>
    if (typeof inner.request_id === 'string' && inner.request_id.length <= 128)
      requestId = inner.request_id
  } catch {
    // not JSON
  }
  return new ApiClientError(message, code, res.status, details, requestId)
}

/**
 * The CSV columns in words, by the API's column name (FindingExportRow, in its
 * order). The English text; the console's language comes from the message
 * `findings.export.column.<name>`. A column the API adds later keeps its raw
 * name until it is listed here (the test compares this list with the header).
 */
export const FINDINGS_EXPORT_COLUMN_LABELS: Readonly<Record<string, string>> = {
  id: 'Finding ID',
  title: 'Title',
  display_title: 'Title with target',
  severity: 'Severity',
  status: 'Status',
  priority_class: 'Priority',
  source: 'Source',
  finding_type: 'Finding type',
  practice: 'Practice',
  tool_name: 'Tool',
  rule_id: 'Rule ID',
  rule_name: 'Rule name',
  cve_id: 'CVE',
  cve_ids: 'All CVEs',
  cwe_ids: 'CWEs',
  cvss_score: 'CVSS score',
  cvss_vector: 'CVSS vector',
  epss_score: 'EPSS score',
  epss_percentile: 'EPSS percentile',
  is_in_kev: 'Known exploited',
  exploit_available: 'Exploit available',
  exploit_feed: 'Exploitation reported by the feed',
  exploit_feed_source: 'Exploitation feed',
  exploit_feed_at: 'Exploitation reported at',
  is_reachable: 'Reachable',
  sla_status: 'SLA status',
  sla_deadline: 'SLA due date',
  asset_id: 'Asset ID',
  asset_name: 'Asset',
  asset_type: 'Asset type',
  file_path: 'File path',
  start_line: 'Start line',
  end_line: 'End line',
  network_port: 'Port',
  network_transport: 'Transport',
  network_service: 'Service',
  family: 'Family',
  assigned_to: 'Assignee',
  observation: 'Observation',
  validation: 'Validation',
  verification_state: 'Verification',
  hold_reasons: 'Hold reasons',
  first_detected_at: 'First detected',
  last_seen_at: 'Last seen',
  resolved_at: 'Resolved',
  created_at: 'Created',
  updated_at: 'Updated',
  via: 'AI agents',
  turn: 'Whose turn',
  reviewer: 'Reviewer',
  reviewer_id: 'Reviewer ID',
  triaged_by: 'Triaged by',
  triaged_at: 'Triaged on',
  triage_decision: 'Triage decision',
}

/** One CSV cell: quoted when it holds a comma, a quote or a line break. */
function csvCell(text: string): string {
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

/** The header is read from the first bytes only; the rows are never parsed. */
const HEADER_PROBE_BYTES = 8192

/**
 * The same CSV with its header row in words: `label` gives the name of a
 * column (undefined keeps the raw name). Only the first line is rewritten;
 * every row, and with it every value, is passed on byte for byte. A file whose
 * first line is not a plain list of column names is returned unchanged.
 */
export async function withReadableCsvHeader(
  csv: Blob,
  label: (column: string) => string | undefined
): Promise<Blob> {
  const probe = await csv.slice(0, HEADER_PROBE_BYTES).text()
  const end = probe.indexOf('\n')
  if (end < 0) return csv
  const line = probe.slice(0, end).replace(/\r$/, '')
  // Column names are lower-case words: one byte per character, so `end` is
  // also the header's length in bytes.
  if (!/^[a-z0-9_]+(,[a-z0-9_]+)*$/.test(line)) return csv
  const header = line
    .split(',')
    .map((column) => csvCell(label(column) ?? column))
    .join(',')
  return new Blob([header, csv.slice(end)], { type: csv.type })
}

function fileNameOf(res: Response, format: 'csv' | 'ndjson'): string {
  const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')
  return match?.[1] ?? `findings-${new Date().toISOString().slice(0, 10)}.${format}`
}

/** The records of a CSV text without its header; a quoted cell may hold line breaks. */
export function countCsvRows(text: string): number {
  let rows = 0
  let quoted = false
  for (const c of text) {
    if (c === '"') quoted = !quoted
    else if (c === '\n' && !quoted) rows++
  }
  if (text !== '' && !text.endsWith('\n')) rows++
  return Math.max(0, rows - 1)
}

/**
 * Downloads the export at `path` (from buildFindingsExportUrl). GET is not a
 * mutation, so no CSRF header is needed; `credentials: 'include'` carries the
 * session cookies. Throws an ApiClientError on a non-2xx.
 */
export async function downloadFindingsExport(
  path: string,
  format: 'csv' | 'ndjson',
  options: {
    /**
     * CSV only: the name of a column in words. Given, the saved file's header
     * row reads in words; left out, it keeps the API's column names (what a
     * script reads).
     */
    columnLabel?: (column: string) => string | undefined
  } = {}
): Promise<FindingsExportResult> {
  const res = await fetch(`${getApiBaseUrl()}${path}`, { credentials: 'include' })
  if (!res.ok) throw await exportError(res)
  const rawMax = Number.parseInt(res.headers.get(FINDINGS_EXPORT_MAX_ROWS_HEADER) ?? '', 10)
  const raw = await res.blob()
  const blob =
    format === 'csv' && options.columnLabel
      ? await withReadableCsvHeader(raw, options.columnLabel)
      : raw
  const full = format === 'csv' && rawMax > 0 && countCsvRows(await raw.text()) >= rawMax
  const name = fileNameOf(res, format)
  const filename = full ? name.replace(/(\.csv)?$/, `-first-${rawMax}.csv`) : name
  let objectUrl: string | null = null
  try {
    objectUrl = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = objectUrl
    a.download = filename
    a.rel = 'noopener'
    a.click()
  } finally {
    if (objectUrl) URL.revokeObjectURL(objectUrl)
  }
  return { filename, maxRows: Number.isFinite(rawMax) && rawMax > 0 ? rawMax : undefined, full }
}

/**
 * True when the list holds more findings than the export could carry.
 * `listCapped`: the list counted only up to `listTotal` and more match.
 */
export function exportTruncated(
  listTotal: number | undefined,
  maxRows: number | undefined,
  listCapped = false
) {
  if (typeof listTotal !== 'number' || typeof maxRows !== 'number') return false
  return listCapped ? listTotal >= maxRows : listTotal > maxRows
}
