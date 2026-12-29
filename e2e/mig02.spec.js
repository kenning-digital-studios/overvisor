// SPDX-License-Identifier: AGPL-3.0-or-later
// The Migrate dialog's tab "Another cluster" against the mock API (e2e/mock-mig02.mjs), signed in as an admin with a session of its own.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const SHOTS = process.env.MIG02_SHOTS
test.describe.configure({ mode: 'parallel' })
test.use({ viewport: { width: 1280, height: 1000 }, baseURL: LIVE })
test.beforeEach(async ({ page }) => { await page.goto('/__mock/session?role=admin&task_ms=1200') })

const shot = (page, name) => (SHOTS ? page.screenshot({ path: `${SHOTS}/${name}.png` }) : null)
const mockCase = (page, name) => page.request.get(`/__mock/mig02?case=${name}`)
async function openTab(page) {
  await page.goto('/guests/291') // license1 on node1
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('tab', { name: 'Another cluster' }).click()
  return dialog
}
async function choose(page, dialog, node = 'lab-a') {
  await dialog.getByTestId('move-to-cluster').click()
  await page.getByTestId('to-cluster-lab2').click()
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId(`to-node-${node}`).click()
}
const checks = (dialog, state) => expect(dialog.getByTestId('move-checks')).toHaveAttribute('data-state', state)

test('a cluster or node that is not ready cannot be chosen and says why', async ({ page }) => {
  const dialog = await openTab(page)
  await expect(dialog.getByTestId('move-submit-reason')).toHaveText('Choose a cluster first.')
  await dialog.getByTestId('move-to-cluster').click()
  const lab3 = page.getByTestId('to-cluster-lab3')
  await expect(lab3).toHaveAttribute('aria-disabled', 'true')
  await expect(lab3).toHaveAccessibleDescription('No incoming token in clusters.json')
  await expect(page.getByTestId('to-cluster-edge')).toContainText('Not reachable')
  await shot(page, 'targets')
  await lab3.click({ force: true })
  await expect(dialog.getByTestId('move-to-node')).toHaveCount(0)
  await page.getByTestId('to-cluster-lab2').click()
  await dialog.getByTestId('move-to-node').click()
  await expect(page.getByTestId('to-node-lab-c')).toContainText('Its address is not in clusters.json')
})

test('one menu for each source: its other rows follow, and the choices are checked again', async ({ page }) => {
  const dialog = await openTab(page)
  await choose(page, dialog)
  const disks = dialog.getByTestId('move-disks')
  await expect(disks.getByRole('combobox')).toHaveCount(2) // san-vm and local-lvm
  await expect(dialog.getByTestId('move-submit-reason')).toHaveText('Choose a storage for every disk.')
  await expect(dialog.getByLabel('Disks: local-lvm to')).toHaveValue('local-lvm')
  await dialog.getByLabel('Disks: san-vm to').selectOption('nfs1')
  for (const k of ['scsi2', 'efidisk0']) await expect(disks.locator(`[data-row=${k}]`)).toContainText('nfs1')
  await expect(dialog.getByTestId('move-submit-reason')).toHaveText('Choose a bridge for every network card.')
  await dialog.getByLabel('Network: vmbr2 to').selectOption('office')
  await expect(dialog.getByTestId('move-nics').locator('[data-row=net2]')).toContainText('office')
  await checks(dialog, 'passed')
  await expect(dialog.getByTestId('move-mode')).toHaveText('Mode Live')
  const { plans } = await (await page.request.get('/__mock/mig02')).json()
  expect(plans.at(-1)).toEqual({ cluster: 'lab2', node: 'lab-a', storages: { 'san-vm': 'nfs1' }, bridges: { vmbr2: 'office' } })
  // another node has other storages: the choices for the first one do not go along
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId('to-node-lab-b').click()
  await expect(dialog.getByLabel('Disks: san-vm to')).toHaveValue('')
  await expect(dialog.getByLabel('Disks: local-lvm to')).toHaveValue('')
})

test('the VM ID: the suggested one, a taken one, and no number', async ({ page }) => {
  const dialog = await openTab(page)
  await choose(page, dialog)
  await expect(dialog.getByTestId('move-vmid')).toHaveAttribute('placeholder', '291')
  await dialog.getByTestId('move-vmid').fill('201')
  await expect(dialog.locator('[data-check=vmid]')).toContainText('VM ID 201 is taken on lab2')
  await dialog.getByTestId('move-vmid').fill('12x')
  await expect(dialog.getByTestId('move-submit-reason')).toHaveText('Fix the VM ID first.')
  await dialog.getByTestId('move-submit').click({ force: true })
  await expect(dialog.getByTestId('move-vmid')).toBeFocused()
})

for (const [name, state, rows] of [['blocked', 'open', ['Blocked', 'Blocked', 'Warning']], ['unknown', 'open', ['Not known']], ['warn', 'open', ['Warning']]]) {
  test(`checks: ${name}`, async ({ page }) => {
    await mockCase(page, name)
    const dialog = await openTab(page)
    await choose(page, dialog)
    await dialog.getByLabel('Disks: san-vm to').selectOption('nfs1')
    await dialog.getByLabel('Network: vmbr2 to').selectOption('office')
    await checks(dialog, state)
    const list = dialog.getByTestId('move-checks').getByRole('listitem')
    await expect(list).toHaveCount(rows.length)
    for (const [i, chip] of rows.entries()) await expect(list.nth(i)).toContainText(chip)
    if (name !== 'warn') await expect(dialog.getByTestId('move-submit-reason')).toHaveText('The checks did not pass.')
    await mockCase(page, 'ready')
    await dialog.getByTestId('move-again').click()
    await checks(dialog, 'passed')
  })
}

test('no other cluster, no answer, and a viewer', async ({ page }) => {
  await mockCase(page, 'none')
  let dialog = await openTab(page)
  await expect(dialog.getByTestId('move-none')).toHaveText('No other cluster')
  await mockCase(page, 'down')
  dialog = await openTab(page)
  await expect(dialog.getByTestId('move-error')).toHaveText('No endpoint of acme-lab answered')
  await page.goto('/__mock/session?role=viewer')
  dialog = await openTab(page)
  await expect(dialog.getByTestId('move-gate')).toHaveText('Needs overvisor-admins')
  await expect(dialog.getByTestId('move-submit')).toHaveAttribute('aria-disabled', 'true')
  const calls = await (await page.request.get('/__mock/calls')).json()
  expect(calls.filter((c) => c.path.includes('/move'))).toEqual([])
})

test('by keyboard: cluster, node, storage', async ({ page }) => {
  const dialog = await openTab(page)
  await dialog.getByTestId('move-to-cluster').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('to-cluster-lab2')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(dialog.getByTestId('move-to-cluster')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(dialog.getByTestId('move-to-node')).toBeFocused()
  await page.keyboard.press('ArrowDown')
  await expect(page.getByTestId('to-node-lab-a')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(dialog.getByTestId('move-to-node')).toHaveText('Node: lab-a')
  await expect(dialog.getByLabel('Disks: san-vm to')).toBeVisible()
})

for (const theme of ['light', 'dark']) {
  for (const width of [1280, 390]) {
    test(`${theme}, ${width} px: nothing is cut, no accessibility fault`, async ({ page }) => {
      await setTheme(page, theme)
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 })
      await mockCase(page, 'blocked')
      const dialog = await (async () => {
        await page.goto('/guests/291?do=migrate')
        const d = page.getByRole('dialog')
        await d.getByRole('tab', { name: 'Another cluster' }).click()
        return d
      })()
      await choose(page, dialog)
      await checks(dialog, 'open')
      await shot(page, `blocked-${theme}-${width}`)
      const wide = await dialog.evaluate((d) => [d, ...d.querySelectorAll('*')].filter((e) => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflowX !== 'visible' && !e.matches('input, select, .sr-only')).map((e) => e.outerHTML.slice(0, 120)))
      expect(wide).toEqual([])
      const axe = await new AxeBuilder({ page }).include('dialog[open]').analyze()
      expect(axe.violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([])
      await dialog.getByTestId('move-checks').scrollIntoViewIfNeeded()
      await shot(page, `blocked-${theme}-${width}-end`)
    })
  }
}
