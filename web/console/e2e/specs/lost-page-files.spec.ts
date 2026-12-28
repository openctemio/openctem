import { test, expect } from '@playwright/test'
import { everyLoss, filesOf, sample } from '../../../e2e/helpers/lost-files'

/** The console's pages repair a lost file or say so (server/docs/specs/lost-page-files.md). */
test('Organizations, each file gone: a working page or the message', async ({
  page,
  browser,
  baseURL,
  storageState,
}) => {
  test.setTimeout(900_000)
  const files = await filesOf(page, '/organizations', (p) =>
    expect(p.locator('main h1')).toBeVisible()
  )
  expect(files.length).toBeGreaterThan(10)
  await everyLoss(
    browser,
    { baseURL, storageState },
    '/organizations',
    sample(files),
    'gone',
    'main h1'
  )
})
