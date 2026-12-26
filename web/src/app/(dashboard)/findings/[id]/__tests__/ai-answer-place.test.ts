/**
 * The AI's answer has one place on the finding page: the Overview tab, under
 * "Why it matters". Nobody looks for it in Details.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, it } from 'vitest'

const page = readFileSync(join(__dirname, '../page.tsx'), 'utf8')
const tab = (name: string) =>
  page.split(`<TabsContent value="${name}">`)[1]?.split('</TabsContent>')[0] ?? ''

it('shows the AI answer once, on Overview, right after "Why it matters"', () => {
  expect(tab('overview')).toMatch(/<FindingWhyItMatters[^>]*\/>\s*<FindingAIAnswer/)
  expect(page.match(/<FindingAIAnswer/g)).toHaveLength(1)
  const details = readFileSync(
    join(process.cwd(), 'src/features/findings/components/detail/overview-tab.tsx'),
    'utf8'
  )
  expect(details).not.toMatch(/AITriageSummary|FindingAIReviewSection/)
})
