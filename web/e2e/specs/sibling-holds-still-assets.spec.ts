import { siblingsHoldStill } from '../helpers/sibling-walk'

siblingsHoldStill({
  name: 'Assets',
  tag: ['@assets', '@phone'],
  lead: true,
  pages: [
    { path: '/assets?view=categories', via: { view: 1 } },
    { path: '/assets' },
    { path: '/assets/attention' },
    { path: '/assets/groups' },
    { path: '/assets/changes' },
  ],
})
