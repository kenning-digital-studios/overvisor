// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-03 review: a wider sweep than ui03.spec.js (more pages,
// 390 px and 1920x940, light and dark, admin and viewer), keyboard-only checks, and the findings' tests.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })

const signIn = (page, role = 'admin', ms = 300) => page.goto(`/__mock/session?role=${role}&task_ms=${ms}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

const PAGES = ['/guests', '/guests/210', '/guests/290', '/guests/901', '/storage', '/nodes', '/nodes/node2', '/ha', '/activity',
  '/new/vm', '/new/template', '/deploy?template=901']

/** Every visible blocked control, and whether its reason is visible text (not a tooltip) inside the viewport. */
async function audit(page) {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth
    const visible = (el) => !!el && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden'
    // the tooltip keeps an sr-only (1x1 px) copy of its text, linked by aria-describedby: that is not "visible"
    const shown = (el) => visible(el) && !el.closest('.sr-only') && el.getBoundingClientRect().width > 2
    const out = { checked: 0, missing: [], offscreen: [], silent: [] }
    for (const b of document.querySelectorAll('button[aria-disabled=true]')) {
      if (!visible(b) || b.closest('[role=menu]')) continue
      out.checked++
      const name = b.dataset.testid ?? b.getAttribute('aria-label') ?? b.textContent.trim()
      const ids = (b.getAttribute('aria-describedby') ?? '').split(' ').filter(Boolean)
      const why = ids.map((id) => document.getElementById(id)).find((el) => shown(el) && el.textContent.trim() && !el.closest('[role=tooltip]'))
      if (!why) { out.missing.push(name); continue }
      const r = why.getBoundingClientRect()
      if (r.left < -1 || r.right > vw + 1) out.offscreen.push(`${name}: ${Math.round(r.left)}..${Math.round(r.right)} of ${vw}`)
    }
    // A natively disabled button cannot be focused and says nothing: the order allows none without a visible reason.
    for (const b of document.querySelectorAll('button[disabled]')) {
      if (!visible(b) || b.closest('[role=menu]')) continue
      out.silent.push(b.dataset.testid ?? b.getAttribute('aria-label') ?? b.textContent.trim())
    }
    return out
  })
}

for (const [vw, vh] of [[390, 844], [1920, 940]]) {
  for (const scheme of ['light', 'dark']) {
    test(`sweep ${vw}x${vh} ${scheme}: every blocked button says why, visibly and on screen`, async ({ page }) => {
      test.setTimeout(120_000)
      await page.setViewportSize({ width: vw, height: vh })
      await setTheme(page, scheme)
      let checked = 0
      const problems = []
      for (const role of ['admin', 'viewer']) {
        await signIn(page, role)
        for (const path of PAGES) {
          await page.goto(path)
          await page.waitForLoadState('networkidle')
          const a = await audit(page)
          checked += a.checked
          if (a.missing.length) problems.push(`${role} ${path} no visible reason: ${a.missing.join(', ')}`)
          if (a.offscreen.length) problems.push(`${role} ${path} reason off screen: ${a.offscreen.join(', ')}`)
          if (a.silent.length) problems.push(`${role} ${path} natively disabled: ${a.silent.join(', ')}`)
        }
      }
      expect(problems).toEqual([])
      expect(checked).toBeGreaterThan(10)
    })
  }
}

test('keyboard only: Tab reaches a blocked Create; Space moves focus to the first problem; nothing is sent', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/new/vm')
  const submit = page.getByTestId('create-submit')
  await expect(submit).toHaveAttribute('aria-disabled', 'true')
  await page.locator('#vm-name').focus()
  let reached = false
  for (let i = 0; i < 200 && !reached; i++) {
    await page.keyboard.press('Tab')
    reached = await submit.evaluate((b) => b === document.activeElement)
  }
  expect(reached, 'Create VM is reachable with Tab while blocked').toBe(true)
  await page.keyboard.press('Space')
  await expect(page.locator('#vm-name')).toBeFocused()
  await expect(page.locator('#vm-name')).toBeInViewport()
  expect(await writes(page)).toEqual([])
})

test('Deploy, 390 px: a blocked click scrolls the first problem into view and focuses it', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/deploy?template=901')
  await page.locator('[data-testid=template-card][data-vmid="901"]').click()
  await page.getByTestId('dep-count').fill('11')
  const submit = page.getByTestId('deploy-submit')
  await submit.scrollIntoViewIfNeeded()
  await expect(page.locator('#dep-count')).not.toBeInViewport()
  await submit.click({ force: true })
  await expect(page.locator('#dep-count')).toBeFocused()
  await expect(page.locator('#dep-count')).toBeInViewport()
  expect(await writes(page)).toEqual([])
})

test('VM 290 at 390 px: Migrate is folded into More, and its reason is still shown under the bar', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/guests/290')
  await expect(page.getByTestId('vm-actions-why')).toBeVisible()
  await expect(page.getByTestId('vm-actions-why')).toContainText('Migrate:')
})

// Regression F2 (was FINDING F2, fixed): the error the form shows is announced by two live regions at once (the "Fix first" list,
// role=alert, and the reason under the button, aria-live=polite, which also wraps the button itself). Each edit that
// changes the first error is read twice.
test('regression F2: a form error is announced by one live region, not two', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/vm')
  await page.locator('#vm-name').fill('bad name')
  await expect(page.getByTestId('create-submit-reason')).toContainText('Name')
  const n = await page.evaluate(() => {
    const msg = document.querySelector('[data-testid=create-submit-reason]').textContent.split(': ').slice(1).join(': ').replace(/\.$/, '').trim()
    const live = [...document.querySelectorAll('[role=alert], [role=status], [aria-live]:not([aria-live=off])')]
      .filter((el) => !el.parentElement.closest('[role=alert], [role=status], [aria-live]:not([aria-live=off])'))
    return live.filter((el) => el.textContent.includes(msg)).length
  })
  expect(n).toBe(1)
})

// Regression F3 (was FINDING F3, fixed; it was like this before UI-03): while a new plan is pending (the 500 ms debounce plus the request),
// the button stays enabled on the previous plan, and the summary shows that plan; a click sends the new body. The
// page says "the summary is what Proxmox gets", and the order says Planning shows a spinner until the plan arrives.
test('regression F3: after an edit, Create waits for the new plan (no click on a stale summary)', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/vm')
  await page.locator('#vm-name').fill('lab-stale')
  await page.getByTestId('iso-search').fill('ubuntu-26')
  await page.getByTestId('iso-option').first().click()
  const submit = page.getByTestId('create-submit')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
  await page.route('**/vms/plan', async (route) => { await new Promise((r) => setTimeout(r, 3000)); await route.continue() })
  await page.getByTestId('vm-memory').fill('3072')
  await page.waitForTimeout(700) // past the debounce: the new plan is in flight
  await expect(submit).toHaveAttribute('aria-disabled', 'true')
})

test('Migrate dialog: blocked by no target and by the HA warning; each says why and a click goes to what to do', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 940 })
  await signIn(page)
  await page.goto('/guests/251')
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  const submit = dialog.getByTestId('migrate-submit')
  await expect(dialog.getByTestId('migrate-submit-reason')).toHaveText('Choose a target node first.')
  await submit.click({ force: true })
  const focused = await page.evaluate(() => ({ name: document.activeElement?.getAttribute('name'), tag: document.activeElement?.tagName }))
  expect(focused).toEqual({ name: 'target', tag: 'INPUT' })
  await dialog.getByTestId('target-node5').click()
  await expect(dialog.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await expect(dialog.getByTestId('migrate-submit-reason')).toHaveText('Confirm the HA rule warning first.')
  await submit.click({ force: true })
  await expect(dialog.getByTestId('ack-violation')).toBeFocused()
  expect(await writes(page)).toEqual([])
})

// The example-data build (no live API): its own server.
test.describe('example-data build', () => {
  test.use({ baseURL: `http://127.0.0.1:${Number(process.env.PW_PORT) || 4173}` })
  // Regression F4 (was FINDING F4, fixed): the Guests IP cell of a running VM without guest-agent data shows "—" and says why only in a
  // title= hover ("The example data have no guest-agent data"; live: "Loading…"). UI-03 made the other "—" branch inline.
  test('regression F4: a running guest\'s empty IP cell says why without hover', async ({ page }) => {
    await page.goto('/guests')
    await expect(page.locator('tbody tr').first()).toBeVisible()
    // the only place the reason lives is the title attribute of the dash
    await expect(page.locator('td span[title="The example data have no guest-agent data"]')).toHaveCount(0)
  })
})

// The new inline reasons (danger tone, muted tone, the planning line, the refusal) pass WCAG 2.1 AA, light and dark.
for (const scheme of ['light', 'dark']) {
  test(`axe ${scheme}, 390 px: New template blocked, a viewer's Deploy, VM 290's reason line`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await setTheme(page, scheme)
    const axe = async () => (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
    await signIn(page)
    await page.goto('/new/template')
    await page.locator('#vm-name').fill('Windows 11 template')
    await expect(page.getByTestId('create-submit-reason')).toBeVisible()
    expect(await axe()).toEqual([])
    await page.goto('/guests/290')
    await expect(page.getByTestId('vm-actions-why')).toBeVisible()
    expect(await axe()).toEqual([])
    await signIn(page, 'viewer')
    await page.goto('/deploy?template=901')
    await page.locator('[data-testid=template-card][data-vmid="901"]').click()
    await expect(page.getByTestId('deploy-submit-reason')).toBeVisible()
    expect(await axe()).toEqual([])
  })
}
