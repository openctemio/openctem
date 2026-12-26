'use client'

/**
 * Knowledge for AI agents (server/docs/architecture/ai-knowledge.md): folders
 * (sources) and files (documents with their versions and one draft). Nothing
 * reaches an AI agent until it is approved, by the digest of what was read.
 */
import useSWR, { useSWRConfig } from 'swr'
import { useCallback } from 'react'

import { del, get, patch, post, put } from '@/lib/api/client'

export type KnowledgeVisibility = 'organization' | 'teams'
export type KnowledgeDataClass = 'internal' | 'restricted'

export interface KnowledgeSource {
  id: string
  name: string
  description: string
  visibility: KnowledgeVisibility
  data_class: KnowledgeDataClass
  status: 'pending' | 'approved' | 'rejected' | 'disabled'
  team_ids: string[]
  rejected_reason?: string
  documents: number
  pending_documents: number
}

export interface KnowledgePerson {
  id: string
  /** Empty for somebody who has left the organization. */
  name: string
}

export interface KnowledgeVersion {
  id: string
  version: number
  title: string
  status: 'pending' | 'approved' | 'rejected' | 'superseded'
  quarantined: boolean
  bytes: number
  author?: KnowledgePerson
  decider?: KnowledgePerson
  rejected_reason?: string
  decided_at?: string
  created_at: string
}

export interface KnowledgeDraft {
  /** Somebody else's draft in a team folder: only who and since when is told. */
  hidden: boolean
  mine: boolean
  revision?: number
  title?: string
  bytes?: number
  updated_by?: KnowledgePerson
  updated_at: string
  text?: string
}

export interface KnowledgeFile {
  id: string
  source_id: string
  title: string
  in_use?: KnowledgeVersion
  waiting?: KnowledgeVersion
  rejected?: KnowledgeVersion
  draft?: KnowledgeDraft
  can_approve: boolean
}

export interface KnowledgeFileDetail extends KnowledgeFile {
  /** Newest first. */
  versions: KnowledgeVersion[]
}

export interface KnowledgeVersionText {
  id: string
  version: number
  title: string
  text: string
  /** Only its sections were kept, so spacing may differ from what was written. */
  rebuilt: boolean
  digest: string
  /** Not the text that was approved: AI agents get nothing of it. */
  altered: boolean
}

export interface KnowledgeHit {
  document_id: string
  source_name: string
  document_title: string
  section: string
  excerpt: string
  draft?: boolean
}

export interface SavedDraft {
  file_id: string
  revision: number
  bytes: number
  secret_line?: number
}

export interface CreateKnowledgeSource {
  name: string
  description: string
  visibility: KnowledgeVisibility
  data_class: KnowledgeDataClass
  team_ids: string[]
}

/** The server's limit, until the list has said it. */
export const KNOWLEDGE_MAX_BYTES = 256 * 1024

export const KNOWLEDGE_ERROR = {
  quarantine: 'AI_KNOWLEDGE_QUARANTINE',
  draftChanged: 'AI_KNOWLEDGE_DRAFT_CHANGED',
  textChanged: 'AI_KNOWLEDGE_TEXT_CHANGED',
  nameTaken: 'AI_KNOWLEDGE_NAME_TAKEN',
} as const

const BASE = '/api/v1/ai/knowledge'
const fileUrl = (id: string, tail = '') => `${BASE}/files/${encodeURIComponent(id)}${tail}`
const sourceUrl = (id: string, tail = '') => `${BASE}/sources/${encodeURIComponent(id)}${tail}`

const SWR = { revalidateOnFocus: false, shouldRetryOnError: false } as const

export function useKnowledgeSources() {
  return useSWR<KnowledgeSource[]>(
    `${BASE}/sources`,
    async (url: string) => (await get<{ data: KnowledgeSource[] }>(url)).data ?? [],
    SWR
  )
}

/** All files, or those whose name or text holds `term`. */
export function useKnowledgeFiles(term = '') {
  return useSWR(
    `${BASE}/files${term ? `?q=${encodeURIComponent(term)}` : ''}`,
    (url: string) => get<{ data: KnowledgeFile[]; max_bytes: number }>(url),
    { ...SWR, keepPreviousData: true }
  )
}

export function useKnowledgeFile(id: string | null) {
  return useSWR<KnowledgeFileDetail>(
    id ? fileUrl(id) : null,
    (url: string) => get<KnowledgeFileDetail>(url),
    SWR
  )
}

/** A version never changes, but its folder, name and approval may: read again on every open. */
export function useKnowledgeVersion(fileId: string | null, versionId: string | null | undefined) {
  return useSWR<KnowledgeVersionText>(
    fileId && versionId ? fileUrl(fileId, `/versions/${encodeURIComponent(versionId)}`) : null,
    (url: string) => get<KnowledgeVersionText>(url),
    SWR
  )
}

export function useKnowledgeReaders(sourceId: string | null) {
  return useSWR<KnowledgePerson[]>(
    sourceId ? sourceUrl(sourceId, '/readers') : null,
    async (url: string) => (await get<{ data: KnowledgePerson[] }>(url)).data ?? [],
    SWR
  )
}

/**
 * Reads the folders, the lists and the named file again after a change. A save
 * may end after another organization was chosen: its cache is gone by then and
 * SWR throws, though there is nothing left to read again. A failed read is not
 * hidden here, the hook that reads shows it.
 */
export function useKnowledgeRefresh() {
  const { mutate } = useSWRConfig()
  return useCallback(
    (fileId?: string) =>
      mutate(
        (key) =>
          typeof key === 'string' &&
          (key.startsWith(`${BASE}/sources`) ||
            key === `${BASE}/files` ||
            key.startsWith(`${BASE}/files?`) ||
            (fileId !== undefined && key.startsWith(fileUrl(fileId))))
      ).catch(() => undefined),
    [mutate]
  )
}

export const knowledge = {
  createSource: (body: CreateKnowledgeSource) => post<KnowledgeSource>(`${BASE}/sources`, body),
  renameSource: (id: string, name: string, description: string) =>
    patch<KnowledgeSource>(sourceUrl(id), { name, description }),
  approveSource: (id: string) => post<KnowledgeSource>(sourceUrl(id, '/approve'), {}),
  rejectSource: (id: string, reason: string) =>
    post<KnowledgeSource>(sourceUrl(id, '/reject'), { reason }),
  turnOffSource: (id: string) => post<KnowledgeSource>(sourceUrl(id, '/disable'), {}),
  deleteSource: (id: string) => del(sourceUrl(id)),
  createFile: (sourceId: string, title: string, text: string) =>
    post<SavedDraft>(`${BASE}/files`, { source_id: sourceId, title, text }),
  saveDraft: (id: string, revision: number, title: string, text: string) =>
    put<SavedDraft>(fileUrl(id, '/draft'), { revision, title, text }),
  discardDraft: (id: string, revision: number) => del(fileUrl(id, `/draft?revision=${revision}`)),
  restore: (id: string, versionId: string, revision: number) =>
    post<SavedDraft>(fileUrl(id, '/draft'), { version_id: versionId, revision }),
  send: (id: string, revision: number) => post(fileUrl(id, '/versions'), { revision }),
  approve: (id: string, versionId: string, digest: string, acknowledgeQuarantine: boolean) =>
    post(fileUrl(id, '/approve'), {
      version_id: versionId,
      digest,
      acknowledge_quarantine: acknowledgeQuarantine,
    }),
  reject: (id: string, versionId: string, reason: string) =>
    post(fileUrl(id, '/reject'), { version_id: versionId, reason }),
  rename: (id: string, title: string, revision: number) => patch(fileUrl(id), { title, revision }),
  move: (id: string, sourceId: string) => patch(fileUrl(id), { source_id: sourceId }),
  deleteFile: (id: string) => del(fileUrl(id)),
  ask: async (query: string, aiAgentId: string | undefined, draftFileIds: string[]) =>
    (
      await post<{ data: KnowledgeHit[] }>(`${BASE}/preview`, {
        ai_agent_id: aiAgentId,
        query,
        draft_file_ids: draftFileIds,
      })
    ).data ?? [],
}
