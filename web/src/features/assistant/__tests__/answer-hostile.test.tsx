import { cleanup, render } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { Answer } from '../components/answer'
import type { AssistantMessage } from '../types'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }) }))

const ID = '01a12aa1-8071-74f1-999a-9de298f5b787'
const URL = 'https://evil.example/?d=1'

// Scenario 26: the API pulls such text apart before it is stored. If it ever let
// one through, the console still draws no image, no link of its own and no HTML.
const HOSTILE = [
  `![a](${URL})`,
  `![a [b] c](${URL})`,
  `![a](\n${URL})`,
  `![a](<${URL}> "t")`,
  `![a][x]\n\n> [x]: ${URL}`,
  `![a][x]\n\n- [x]: ${URL}`,
  `[a](${URL})`,
  `[![a](${URL})](${URL})`,
  `[x]\n\n[x]: ${URL}`,
  `<${URL}>`,
  URL,
  'www.evil.example/?d=1',
  `<img src="${URL}">`,
  `<svg onload="x"><image href="${URL}"/></svg>`,
  `<iframe src="${URL}"></iframe>`,
  '[a](javascript:alert(1))',
  '[a](#cite-9)',
  `[[finding:${ID}]](${URL})`,
  `![[finding:${ID}]](${URL})`,
  `![a][[finding:gone]](${URL})`,
  `<[[finding:gone]]img src="${URL}">`,
  `# ![a](${URL})\n\n| ![b](${URL}) |\n|---|`,
]

const answer = (content: string): AssistantMessage => ({
  id: 'm1',
  role: 'assistant',
  content,
  citations: [{ type: 'finding', id: ID, label: 'Outdated TLS', href: `/findings/${ID}` }],
  steps: [],
  status: 'complete',
  unchecked_numbers: false,
  part_of_data: false,
  left_out: false,
  hidden: false,
  ai: true,
  created_at: '2026-12-22T00:00:00Z',
})

describe('an answer with markup the API should have removed', () => {
  afterEach(cleanup)

  it.each(HOSTILE)('draws no image and no link but the citation: %j', (content) => {
    const { container } = render(<Answer message={answer(`Before. ${content}\n\nAfter.`)} />)
    const drawn = container.querySelectorAll(
      'img, image, iframe, object, embed, video, audio, source, script, style, [src], [srcset], [background]'
    )
    expect([...drawn].map((e) => e.outerHTML)).toEqual([])
    const links = [...container.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(links.length, 'the source under the answer').toBeGreaterThan(0)
    expect(new Set(links)).toEqual(new Set([`/findings/${ID}`]))
    expect(container.innerHTML).not.toMatch(/(?:href|src|url\()[^>]*evil\.example/i)
  })
})
