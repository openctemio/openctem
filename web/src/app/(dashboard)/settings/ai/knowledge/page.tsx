'use client'

import { Main } from '@/components/layout'
import { KnowledgeWorkspace } from '@/features/ai-knowledge/components/knowledge-workspace'

/** Settings > AI > Knowledge: writing documents for AI agents. */
export default function AIKnowledgePage() {
  return (
    <Main>
      <KnowledgeWorkspace />
    </Main>
  )
}
