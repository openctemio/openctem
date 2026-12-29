import type { StateTone } from '@/components/document-workspace/document-tree'
import type { useTranslation } from '@/context/i18n-provider'

import type {
  KnowledgeFile,
  KnowledgeSource,
  KnowledgeVersion,
  KnowledgeVisibility,
} from '../api/use-ai-knowledge'

type T = ReturnType<typeof useTranslation>['t']

export type FileState = 'draft' | 'waiting' | 'heldBack' | 'rejected' | 'inUse'

/** The one word for a file: what somebody has to do next comes first. */
export function fileState(f: KnowledgeFile): FileState {
  if (f.draft && !f.draft.hidden) return 'draft'
  if (f.waiting) return f.waiting.quarantined ? 'heldBack' : 'waiting'
  if (f.rejected) return 'rejected'
  if (f.in_use) return 'inUse'
  return 'draft'
}

export function stateWord(t: T, state: FileState): { label: string; tone: StateTone } {
  switch (state) {
    case 'draft':
      return { label: t('settings.ai.knowledge.state.draft', 'Draft'), tone: 'warning' }
    case 'waiting':
      return { label: t('settings.ai.knowledge.state.waiting', 'Waiting'), tone: 'warning' }
    case 'heldBack':
      return { label: t('settings.ai.knowledge.state.heldBack', 'Held back'), tone: 'warning' }
    case 'rejected':
      return { label: t('settings.ai.knowledge.state.rejected', 'Rejected'), tone: 'destructive' }
    case 'inUse':
      return { label: t('settings.ai.knowledge.state.inUse', 'In use'), tone: 'muted' }
  }
}

export function versionWord(t: T, v: KnowledgeVersion): { label: string; tone: StateTone } {
  if (v.status === 'superseded')
    return { label: t('settings.ai.knowledge.state.replaced', 'Replaced'), tone: 'muted' }
  if (v.status === 'approved') return stateWord(t, 'inUse')
  if (v.status === 'rejected') return stateWord(t, 'rejected')
  return stateWord(t, v.quarantined ? 'heldBack' : 'waiting')
}

/** Who reads a folder. A sensitive one that names no team stays with its managers. */
export function readersNote(
  t: T,
  s: Pick<KnowledgeSource, 'visibility' | 'team_ids' | 'data_class'>
): string {
  if (s.visibility === 'teams') {
    // Somebody who only reads is not told which teams.
    return s.team_ids?.length
      ? t('settings.ai.knowledge.teams', '{count, plural, one {# team} other {# teams}}', {
          count: s.team_ids.length,
        })
      : t('settings.ai.knowledge.folder.teams', 'Only some teams')
  }
  return s.data_class === 'restricted'
    ? t('settings.ai.knowledge.managers', 'Who manages knowledge')
    : t('settings.ai.knowledge.everyone', 'Everyone')
}

/** What "sensitive" does and does not keep: who reads the texts, and where they can go. */
export function restrictedNote(t: T, visibility: KnowledgeVisibility): string {
  const who =
    visibility === 'teams'
      ? t('settings.ai.knowledge.restricted.teams', 'Only the teams you choose read it here.')
      : t(
          'settings.ai.knowledge.restricted.managers',
          'Only people who manage AI knowledge read it here.'
        )
  return `${who} ${restrictedSpreads(t)}`
}

export const restrictedSpreads = (t: T) =>
  t(
    'settings.ai.knowledge.restricted.spreads',
    'An answer of an AI agent can repeat it to everybody who may read the finding.'
  )

export function folderState(
  t: T,
  s: KnowledgeSource
): { label: string; tone: StateTone } | undefined {
  if (s.status === 'disabled')
    return { label: t('settings.ai.knowledge.state.off', 'Off'), tone: 'muted' }
  return s.status === 'rejected' ? stateWord(t, 'rejected') : undefined
}

/** A folder that takes files: it is not off and not rejected. */
export const takesFiles = (s: KnowledgeSource) => s.status === 'pending' || s.status === 'approved'
