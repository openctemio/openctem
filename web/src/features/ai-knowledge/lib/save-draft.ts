/** Saving a file from the editor: a new file is made by its first save. */

import { SaveConflict, SaveRefused } from '@/components/document-workspace/lib/draft-saver'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'

import {
  KNOWLEDGE_ERROR,
  knowledge,
  type KnowledgePerson,
  type SavedDraft,
} from '../api/use-ai-knowledge'

const isCode = (err: unknown, code: string) => err instanceof ApiClientError && err.code === code

/**
 * What the draft saver does about an error: a conflict asks the person, a
 * refused text waits for a change, and everything else is tried again.
 */
function sort(err: unknown): unknown {
  if (!(err instanceof ApiClientError)) return err
  if (err.code === KNOWLEDGE_ERROR.draftChanged) {
    const d = err.details as { revision?: number; saved_by?: KnowledgePerson; saved_at?: string }
    return new SaveConflict({
      revision: d?.revision ?? 0,
      by: d?.saved_by?.name || undefined,
      at: d?.saved_at,
    })
  }
  const again = [401, 408, 429].includes(err.statusCode)
  return err.statusCode >= 400 && err.statusCode < 500 && !again
    ? new SaveRefused(getErrorMessage(err))
    : err
}

const numbered = (name: string, n: number) =>
  n === 1 ? name : name.replace(/(\.[a-z]+)?$/i, (end) => `-${n}${end}`)

const MAX_NAMES = 20

export interface SaveDraftInput {
  /** null: not on the server yet. */
  fileId: string | null
  sourceId: string
  revision: number
  title: string
  text: string
  /** The name came from the heading: a taken one gets a number. */
  autoName: boolean
}

export async function saveDraft(d: SaveDraftInput): Promise<SavedDraft & { title: string }> {
  for (let n = 1; ; n++) {
    const title = numbered(d.title, n)
    try {
      const saved = d.fileId
        ? await knowledge.saveDraft(d.fileId, d.revision, title, d.text)
        : await knowledge.createFile(d.sourceId, title, d.text)
      return { ...saved, title }
    } catch (err) {
      if (!d.autoName || n >= MAX_NAMES || !isCode(err, KNOWLEDGE_ERROR.nameTaken)) throw sort(err)
    }
  }
}
