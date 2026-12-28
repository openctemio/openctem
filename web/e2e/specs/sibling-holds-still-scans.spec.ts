import { siblingsHoldStill } from '../helpers/sibling-walk'

siblingsHoldStill({
  name: 'Scans',
  tag: ['@scans', '@phone'],
  lead: true,
  pages: [
    { path: '/scans' },
    { path: '/scans/runs' },
    { path: '/scans/workflows' },
    { path: '/scans/approvals' },
    { path: '/scans/lookup' },
  ],
})
