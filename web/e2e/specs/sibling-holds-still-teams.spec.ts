import { siblingsHoldStill } from '../helpers/sibling-walk'

siblingsHoldStill({
  name: 'Teams',
  tag: ['@settings', '@phone'],
  lead: true,
  pages: [
    { path: '/settings/teams', via: { tab: 0 } },
    { path: '/settings/teams?tab=assignment-rules', via: { tab: 1 } },
  ],
})
