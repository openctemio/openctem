import { siblingsHoldStill } from '../helpers/sibling-walk'

siblingsHoldStill({
  name: 'Attack surface',
  tag: ['@attack-surface', '@phone'],
  lead: true,
  pages: [
    { path: '/attack-surface' },
    { path: '/attack-surface/review' },
    { path: '/attack-surface/changes' },
    { path: '/attack-surface/exposures' },
    { path: '/attack-surface/technologies' },
    { path: '/attack-surface/certificates' },
    { path: '/attack-surface/web' },
    { path: '/attack-surface/lookalikes' },
    { path: '/attack-surface/pages' },
    { path: '/attack-surface/discovery' },
  ],
})
