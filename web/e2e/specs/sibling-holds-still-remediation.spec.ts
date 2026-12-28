import { siblingsHoldStill } from '../helpers/sibling-walk'

siblingsHoldStill({
  name: 'Remediation',
  tag: ['@remediation', '@phone'],
  lead: true,
  pages: [
    { path: '/remediation' },
    { path: '/remediation/suggestions' },
    { path: '/remediation/tasks' },
  ],
})
