// SPDX-License-Identifier: AGPL-3.0-or-later
// The move to another cluster itself, how it ends, and the page of an original that was kept, against e2e/mock-mig02.mjs.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const SHOTS = process.env.MIG02_SHOTS
test.describe.configure({ mode: 'parallel' })
test.use({ viewport: { width: 1280, height: 1000 }, baseURL: LIVE })
test.beforeEach(async ({ page }) => { await page.goto('/__mock/session?role=admin&task_ms=400') })

const shot = (page, name) => (SHOTS ? page.screenshot({ path: `${SHOTS}/${name}.png` }) : null)
const mock = async (page, query) => (await page.request.get(`/__mock/mig02?${query}`)).json()
const moves = async (page) => (await (await page.request.get('/__mock/writes')).json()).filter((w) => w.path.endsWith('/move'))
const SENT = { cluster: 'lab2', node: 'lab-a', vmid: 291, storages: { 'san-vm': 'nfs1', 'local-lvm': 'local-lvm' }, bridges: { vmbr0: 'vmbr0', vmbr2: 'office' }, online: true }

/** The dialog of license1 (VM 291 on node1) with everything chosen and checked. */
async function ready(page) {
  await page.goto('/guests/291?do=migrate')
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('tab', { name: 'Another cluster' }).click()
  await dialog.getByTestId('move-to-cluster').click()
  await page.getByTestId('to-cluster-lab2').click()
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId('to-node-lab-a').click()
  await dialog.getByLabel('Disks: san-vm to').selectOption('nfs1')
  await dialog.getByLabel('Network: vmbr2 to').selectOption('office')
  await expect(dialog.getByTestId('move-checks')).toHaveAttribute('data-state', 'passed')
  return dialog
}
async function openJob(page) {
  await page.getByTestId('task-tray').click()
  await page.getByTestId('job-row').getByRole('link').click()
  await expect(page.getByTestId('move-outcome')).toBeVisible({ timeout: 10_000 })
}

test('keep: what was checked is sent once, and the original says where the VM went', async ({ page }) => {
  const dialog = await ready(page)
  await expect(dialog.getByRole('radio', { name: 'Keep, stopped and locked' })).toBeChecked()
  await dialog.getByTestId('move-submit').click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByTestId('toast').filter({ hasText: 'Move license1 to lab2: OK' })).toBeVisible({ timeout: 10_000 })
  const sent = await moves(page)
  expect(sent).toHaveLength(1)
  expect(sent[0].body).toEqual({ ...SENT, after: 'keep', digest: expect.any(String) })
  await expect(page.getByTestId('vm-moved')).toHaveText('Moved to lab2, VM 291')
  await expect(page.getByRole('link', { name: 'Moved to lab2, VM 291' })).toHaveAttribute('href', '/c/lab2/guests/291')
  await expect(page.getByTestId('vm-moved-remove')).toContainText('node1, cluster acme-lab')
  await expect(page.getByTestId('vm-moved-remove').locator('pre')).toHaveText('qm unlock 291\nqm destroy 291 --purge')
  await expect(page.getByTestId('power-main')).toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('vm-actions-why')).toContainText('Start: Moved to lab2, VM 291')
  await openJob(page)
  await expect(page.getByTestId('move-outcome')).toHaveAttribute('data-state', 'moved')
  await expect(page.getByTestId('job-vm-link')).toHaveCount(0)
  await expect(page.getByTestId('move-open-target')).toHaveAttribute('href', '/c/lab2/guests/291')
})

test('the target cannot be read, or lost the VM: no command deletes the original', async ({ page }) => {
  const dialog = await ready(page)
  await dialog.getByTestId('move-submit').click()
  await expect(page.getByTestId('vm-moved')).toBeVisible({ timeout: 10_000 })
  for (const [there, said] of [['null', 'not known if it is there'], ['false', 'not there now']]) {
    await mock(page, `there=${there}`)
    await page.goto('/guests/291')
    await expect(page.getByTestId('vm-moved')).toHaveText(`Moved to lab2, VM 291: ${said}`)
    await expect(page.getByTestId('vm-moved-remove')).toHaveCount(0)
  }
})

test('delete needs the exact name, and another target asks again', async ({ page }) => {
  const dialog = await ready(page)
  await dialog.getByRole('radio', { name: 'Delete' }).check()
  const submit = dialog.getByTestId('move-submit')
  await expect(dialog.getByTestId('move-submit-reason')).toHaveText('Type license1 above to confirm.')
  await dialog.getByTestId('move-confirm').fill('License1')
  await submit.click({ force: true })
  await expect(dialog.getByTestId('move-confirm')).toBeFocused()
  expect(await moves(page)).toEqual([])
  await dialog.getByTestId('move-confirm').fill('license1')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  await shot(page, 'delete')
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId('to-node-lab-b').click()
  await expect(dialog.getByRole('radio', { name: 'Keep, stopped and locked' })).toBeChecked()
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId('to-node-lab-a').click()
  await dialog.getByLabel('Disks: san-vm to').selectOption('nfs1')
  await dialog.getByLabel('Network: vmbr2 to').selectOption('office')
  await dialog.getByRole('radio', { name: 'Delete' }).check()
  await dialog.getByTestId('move-confirm').fill('license1')
  await submit.click()
  await expect(dialog).toHaveCount(0)
  expect((await moves(page)).map((w) => w.body)).toEqual([{ ...SENT, after: 'delete', confirm: 'license1', digest: expect.any(String) }])
  await openJob(page)
  await expect(page.getByTestId('move-open-original')).toHaveCount(0)
})

for (const [refuse, said] of [['conflict', "The VM's configuration changed since the checks"], ['move_blocked', 'nfs1: 240.0 GiB needed, 100.0 GiB free']]) {
  test(`refused, ${refuse}: it is said, and checked again before the next try`, async ({ page }) => {
    const dialog = await ready(page)
    const before = (await mock(page, `refuse=${refuse}`)).plans.length
    await dialog.getByTestId('move-submit').click()
    await expect(dialog.getByTestId('move-refused')).toHaveText(said)
    await expect.poll(async () => (await mock(page, '')).plans.length).toBe(before + 1)
    await expect(dialog.getByTestId('move-submit')).not.toHaveAttribute('aria-disabled', 'true')
  })
}

for (const refuse of ['write_uncertain', 'drop']) {
  test(`no answer (${refuse}): it is not known, and it is not sent again`, async ({ page }) => {
    const dialog = await ready(page)
    await mock(page, `refuse=${refuse}`)
    await dialog.getByTestId('move-submit').click()
    await expect(dialog.getByTestId('move-unsure')).toContainText('It is not known whether the move started: look at the tasks of node1.')
    await dialog.getByTestId('move-submit').click({ force: true })
    expect((await moves(page)).length).toBe(1)
  })
}

for (const [outcome, said, commands] of [
  ['leftover', 'A part of it is left on lab-a of lab2', ['Shell of lab-a, cluster lab2', 'qm unlock 291\nqm stop 291\nqm destroy 291 --purge']],
  ['both', 'Both copies of license1 run', null], ['not_deleted', 'The original was not deleted', ['Shell of node1, cluster acme-lab', 'qm unlock 291']],
  ['unknown', 'Not known whether license1 moved', null],
]) {
  for (const [theme, width] of [['light', 1280], ['dark', 390]]) {
    test(`the end: ${outcome} (${theme}, ${width} px)`, async ({ page }) => {
      await setTheme(page, theme)
      const dialog = await ready(page)
      await mock(page, `outcome=${outcome}`)
      await dialog.getByTestId('move-submit').click()
      await expect(page.getByTestId('toast').filter({ hasText: said })).toBeVisible({ timeout: 10_000 })
      await openJob(page)
      await page.setViewportSize({ width, height: 900 })
      const box = page.getByTestId('move-outcome')
      await expect(box).toHaveAttribute('data-state', outcome)
      await expect(box).toHaveAttribute('role', outcome === 'not_deleted' ? 'status' : 'alert')
      await expect(page.getByText(said)).toHaveCount(1 + await page.getByTestId('toast').filter({ hasText: said }).count()) // once on the page
      if (commands) for (const c of commands) await expect(box.getByTestId('move-commands')).toContainText(c)
      else await expect(box.getByTestId('move-commands')).toHaveCount(0)
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
      const axe = await new AxeBuilder({ page }).include('[data-testid=job-page]').analyze()
      expect(axe.violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([])
      await shot(page, `end-${outcome}-${theme}-${width}`)
    })
  }
}

for (const [theme, width] of [['light', 390], ['dark', 1280]]) {
  test(`the kept original's page (${theme}, ${width} px)`, async ({ page }) => {
    await setTheme(page, theme)
    const dialog = await ready(page)
    await dialog.getByTestId('move-submit').click()
    await expect(page.getByTestId('vm-moved-remove')).toBeVisible({ timeout: 10_000 })
    await page.setViewportSize({ width, height: 900 })
    // the action bar folds its buttons into More a frame after the resize
    await expect.poll(() => page.evaluate(() => [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1 && !e.closest('[data-scroll-region=x], .sr-only')).slice(0, 4).map((e) => e.outerHTML.slice(0, 160))), { timeout: 3000 }).toEqual([])
    const axe = await new AxeBuilder({ page }).include('[data-testid=vm-header]').analyze()
    expect(axe.violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([])
    await shot(page, `kept-${theme}-${width}`)
  })
}
