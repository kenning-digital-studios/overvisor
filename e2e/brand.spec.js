// SPDX-License-Identifier: AGPL-3.0-or-later
// BRAND-01: the logo in the header, the fonts, and one row where there was one row. The pve build against the mock API.
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })

const home = (page) => page.getByRole('banner').getByRole('link').first()

test('the lockup in the header, the emblem alone when narrow, one file per theme', async ({ page }) => {
  for (const [theme, shown, hidden] of [['light', 0, 1], ['dark', 1, 0]]) {
    await setTheme(page, theme)
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.goto('/guests')
    await expect(home(page)).toHaveAccessibleName('Overvisor')
    const lockup = page.getByTestId('logo-lockup').locator('img')
    await expect(lockup.nth(shown)).toBeVisible()
    await expect(lockup.nth(hidden)).toBeHidden()
    await expect(page.getByTestId('logo-emblem')).toBeHidden()
    // never stretched: drawn in the file's own proportions (3972.2 x 1037.1)
    const box = await lockup.nth(shown).boundingBox()
    expect(box.width / box.height).toBeCloseTo(3972.2 / 1037.1, 1)
    await page.setViewportSize({ width: 400, height: 800 })
    await expect(page.getByTestId('logo-emblem').locator('img').nth(shown)).toBeVisible()
    await expect(page.getByTestId('logo-lockup')).toBeHidden()
  }
})

test('a site with its own name shows the emblem and that name, never the wordmark', async ({ page }) => {
  await page.route('**/api/v1/site', async (route) => {
    const res = await route.fetch()
    await route.fulfill({ response: res, json: { ...(await res.json()), name: 'Acme Console' } })
  })
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.goto('/guests')
  await expect(home(page)).toHaveText('Acme Console')
  await expect(page.getByTestId('logo-lockup')).toHaveCount(0)
  await expect(page.getByTestId('logo-emblem')).toBeVisible()
})

test('node names and ids are set in JetBrains Mono, served by the console; names and labels in Inter', async ({ page }) => {
  await page.goto('/guests')
  const cells = page.locator('tr[data-vmid="218"] td')
  const font = (l) => l.evaluate((el) => getComputedStyle(el).fontFamily.split(',')[0].replaceAll('"', ''))
  await expect(cells.nth(3)).toHaveText('218')
  expect(await font(cells.nth(3))).toBe('JetBrains Mono Variable')
  expect(await font(cells.nth(4))).toBe('JetBrains Mono Variable')
  expect(await font(cells.nth(1))).toBe('Inter Variable')
  await expect.poll(() => page.evaluate(() => [...document.fonts].filter((f) => f.family.includes('JetBrains') && f.status === 'loaded').length)).toBe(1)
})

test('the top bar is one row from 1920 px, two rows down to 1280 px', async ({ page }) => {
  await page.goto('/guests')
  const height = async (width) => { await page.setViewportSize({ width, height: 800 }); return page.getByRole('banner').evaluate((el) => el.offsetHeight) }
  await expect(page.getByTestId('live-status')).toContainText('Live')
  const one = await height(1920)
  expect(one).toBeLessThan(60)
  expect(await height(1280)).toBeLessThan(100)
})

test('running tasks add no width to the top bar: still one row at 1920 px, and the count is readable', async ({ page }) => {
  await page.goto('/__mock/session?role=admin&task_ms=60000')
  await page.setViewportSize({ width: 1920, height: 800 })
  await page.goto('/guests/214')
  await expect(page.getByTestId('live-status')).toContainText('Live')
  const tray = page.getByTestId('task-tray')
  const width = () => tray.evaluate((el) => el.offsetWidth)
  const idle = await width()
  await page.getByRole('button', { name: 'Shut down' }).click()
  await page.getByTestId('inline-confirm-submit').click()
  const count = page.getByTestId('task-running-count')
  await expect(count).toHaveText('1')
  await expect(count).toBeInViewport({ ratio: 1 })
  expect(await width()).toBe(idle)
  expect(await page.getByRole('banner').evaluate((el) => el.offsetHeight)).toBeLessThan(60)
})

test('the timer never changes the top bar: same pill width and bar height at every age and window width', async ({ page }) => {
  // Date.now can be moved forward, so that the label shows any age while the page itself keeps running.
  await page.addInitScript(() => { const real = Date.now.bind(Date); window.__ahead = 0; Date.now = () => real() + window.__ahead * 1000 })
  await page.goto('/__mock/session?role=admin') // a session of its own: other tests make the shared one stale
  await page.setViewportSize({ width: 1920, height: 800 })
  await page.goto('/guests')
  const pill = page.getByTestId('live-status')
  await expect(pill).toHaveText(/^Live · \d+s ago$/)
  const seen = {}
  for (const [ahead, text] of [[0, /^Live · \ds ago$/], [25, /^Live · [23]\ds ago$/], [80, /^Live · [89]\ds ago$/], [240, /^Live · 4m ago$/]]) {
    await page.evaluate((s) => { window.__ahead = s }, ahead)
    await expect(pill).toHaveText(text, { timeout: 15_000 })
    seen[ahead] = { pill: await pill.evaluate((el) => el.getBoundingClientRect().width) }
    for (let width = 1280; width <= 2200; width += 40) {
      await page.setViewportSize({ width, height: 800 })
      seen[ahead][width] = await page.getByRole('banner').evaluate((el) => el.offsetHeight)
    }
  }
  for (const ahead of [25, 80, 240]) expect(seen[ahead]).toEqual(seen[0])
})
