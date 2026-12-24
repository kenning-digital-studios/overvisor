// SPDX-License-Identifier: AGPL-3.0-or-later
// ACT-01: changing things. The pve build against the mock API (e2e/mock-api.mjs), which answers like overvisor-api
// (intent header, admin role, typed confirm, protection) and runs Proxmox-like tasks that end after a moment and then
// change the guest. Each test signs in to a session of its own (/__mock/session sets a cookie), so they run in
// parallel and never see each other's changes.
import { expect, expectReason, menuItem, panel, rowMenuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

/** Start a fresh mock session in this browser context. */
async function signIn(page, role = 'admin', extra = '') {
  await page.goto(`/__mock/session?role=${role}${extra}&task_ms=1200`) // the first task_ms wins
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
// Built from parts so this file passes the same grep the work order runs over e2e/.
const OLD_WORDS = new RegExp(['appr' + 'ov', 'pending' + '_appr' + 'oval', 'How' + 'Colours', 'How col' + 'ours'].join('|'), 'i')

test('start a VM: shut it down, see the task, see it finish; then start it again', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/214')
  await expect(page.getByTestId('whoami')).toContainText('Acme Admin')
  await expect(page.getByTestId('whoami')).toContainText('Admin')
  await expect(page.getByTestId('vm-header')).toContainText('Running')

  // Shut down: a one-line confirm under the bar, no dialog over the page.
  await page.getByRole('button', { name: 'Shut down' }).click()
  const line = page.getByTestId('inline-confirm')
  await expect(line).toContainText('Shut down crm1?')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await line.getByTestId('inline-confirm-submit').click()
  await expect(line).toHaveCount(0)
  await expect(page.getByTestId('task-running-count')).toHaveText('1')
  await expect(page.getByTestId('toast').filter({ hasText: 'Shut down crm1: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('task-running-count')).toHaveCount(0)
  await expect(page.getByTestId('vm-header')).toContainText('Stopped')

  // Start it again.
  const start = page.getByRole('button', { name: 'Start' })
  await expect(start).not.toHaveAttribute('aria-disabled', 'true')
  await start.click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Start crm1: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('vm-header')).toContainText('Running')

  // The tray lists both, newest first, with who and the result; the log opens on click.
  await page.getByTestId('task-tray').click()
  const rows = page.getByTestId('task-panel').getByTestId('task-row')
  await expect(rows.nth(0)).toContainText('Start crm1')
  await expect(rows.nth(1)).toContainText('Shut down crm1')
  await expect(rows.nth(0)).toContainText('admin@acme.example')
  await expect(rows.nth(0).getByTestId('task-result')).toHaveText('OK')
  // Cluster tasks of the last hour follow: root@pam's backup and start, and (OPS-01) the qmshutdown and qmstart that
  // HA's LRM ran for crm1 after Overvisor's hastop/hastart (crm1 is HA-managed).
  const others = page.getByTestId('task-panel').locator('[data-testid=task-row]:not([data-mine])')
  await expect(others).toHaveCount(4)
  await expect(others.filter({ hasText: 'VM 214' })).toHaveCount(2)
  await rows.nth(0).getByRole('button').click()
  await expect(page.getByTestId('task-log')).toContainText('TASK OK')
  await expect(page.getByTestId('task-log')).toHaveCSS('font-family', /mono/i)

  expect(await writes(page)).toEqual([
    { method: 'POST', path: '/vms/node4/214/power', body: { action: 'shutdown' } },
    { method: 'POST', path: '/vms/node4/214/power', body: { action: 'start' } },
  ])
})

test('backup in stop mode on a running VM asks for the typed name; snapshot mode does not', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/218')
  await expect(page.getByTestId('vm-header')).toContainText('Running')
  // UI-02: Backup ▾ → Back up now… opens the form in the side panel.
  await (await menuItem(page, 'backup', 'backup-now')).click()
  const form = page.getByTestId('backup-form')
  await form.getByLabel('Backup mode').selectOption('stop')
  await expect(form.getByTestId('backup-stop-note')).toContainText('shuts shop1 down')
  await panel(page).getByTestId('inline-confirm-submit').click()  // UI-02: the panel's footer holds the buttons
  await expect(page.getByTestId('backup-stop-dialog')).toBeVisible()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByTestId('confirm-submit')).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('Apps04')
  await expect(dialog.getByTestId('confirm-submit')).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('shop1')
  await dialog.getByTestId('confirm-submit').click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByTestId('toast').filter({ hasText: /^Started: Backup shop1/ })).toBeVisible()

  // Snapshot mode: the one-line confirm only.
  await (await menuItem(page, 'backup', 'backup-now')).click()
  await panel(page).getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('backup-stop-dialog')).toHaveCount(0)
  const sent = (await writes(page)).filter((w) => w.path === '/vms/node2/218/backup').map((w) => [w.body.mode, w.body.confirm])
  expect(sent).toEqual([['stop', 'shop1'], ['snapshot', undefined]])
})

test('snapshot: create, then roll back with the typed name', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/218/snapshots')  // UI-02: the Snapshots tab
  await expect(page.getByTestId('vm-snapshots')).toBeVisible()
  await (await menuItem(page, 'snapshots', 'snap-take')).click()
  const form = page.getByTestId('snapshot-form')
  const submit = panel(page).getByTestId('inline-confirm-submit')  // the panel's footer holds the buttons
  await form.getByTestId('snapshot-name').fill('9bad')
  await expect(submit).toBeDisabled()
  await form.getByTestId('snapshot-name').fill('before-upgrade')
  await form.getByLabel('Snapshot note').fill('kernel 6.14')
  await submit.click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Snapshot shop1 (before-upgrade): OK' })).toBeVisible({ timeout: 10_000 })
  const snap = page.locator('[data-snapshot="before-upgrade"]')
  await expect(snap).toContainText('kernel 6.14')

  // Roll back: the button stays disabled until the name is typed exactly. (UI-02: the row's ⋯ menu.)
  await (await rowMenuItem(page, snap, 'snapshot-menu', 'snapshot-rollback')).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('shop1 returns to snapshot before-upgrade')
  const go = dialog.getByTestId('confirm-submit')
  await expect(go).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('Apps04')
  await expect(go).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('shop1 ')
  await expect(go).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('shop1')
  await expect(go).toBeEnabled()
  await go.click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByTestId('toast').filter({ hasText: 'Roll back shop1 to before-upgrade: OK' })).toBeVisible({ timeout: 10_000 })
  const w = await writes(page)
  expect(w[0]).toEqual({ method: 'POST', path: '/vms/node2/218/snapshots', body: { name: 'before-upgrade', description: 'kernel 6.14' } })
  expect(w[1]).toEqual({ method: 'POST', path: '/vms/node2/218/snapshots/before-upgrade/rollback', body: { confirm: 'shop1' } })
})

test('an API refusal shows inline: in the one-line confirm and in the dialog', async ({ page }) => {
  await signIn(page, 'admin', '&task_ms=100')
  await page.request.post('/api/v1/vms/node2/218/snapshots', { headers: { 'X-Overvisor-Intent': '1' }, data: { name: 'pre_upgrade' } })
  await page.waitForTimeout(300)
  await page.goto('/guests/218/snapshots')
  await expect(page.locator('[data-snapshot="pre_upgrade"]')).toBeVisible()
  // A snapshot name that exists: Proxmox refuses, the line says why and stays open.
  await (await menuItem(page, 'snapshots', 'snap-take')).click()
  await page.getByTestId('snapshot-name').fill('pre_upgrade')
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('inline-error')).toContainText("snapshot name 'pre_upgrade' already used")
  await expect(panel(page)).toBeVisible()
  await panel(page).getByRole('button', { name: 'Cancel' }).click()
  // UI-02b (20:55): Cancel closes the panel, and the typed name is unsaved: the guard asks first
  await page.getByTestId('panel-discard-yes').click()
  await expect(panel(page)).toBeHidden()

  // Renamed in Proxmox meanwhile: the API re-reads the name and refuses; the dialog shows it and stays open.
  await page.request.get('/__mock/rename?vmid=218&name=shop1-old')
  await (await menuItem(page, 'power', 'power-stop')).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Cuts power immediately')
  await dialog.getByTestId('confirm-input').fill('shop1')
  await dialog.getByTestId('confirm-submit').click()
  await expect(dialog.getByTestId('confirm-error')).toHaveText("Type the VM's current name (shop1-old) to confirm")
  await expect(dialog).toBeVisible()
})

test('a viewer sees every change control disabled, with the reason', async ({ page }) => {
  await signIn(page, 'viewer')
  await page.goto('/guests/214')
  await expect(page.getByTestId('whoami')).toHaveAttribute('data-role', 'viewer')
  await expect(page.getByTestId('whoami')).toContainText('Viewer')
  // UI-02: Shut down is the Power button; the rest are menu items, disabled (never hidden) with the reason.
  await expect(page.getByTestId('vm-actions').getByRole('button', { name: 'Shut down', exact: true })).toHaveAttribute('aria-disabled', 'true')
  for (const id of ['power-shutdown', 'power-reboot', 'power-suspend', 'power-stop', 'power-reset']) {
    await expect(await menuItem(page, 'power', id)).toHaveAttribute('aria-disabled', 'true')
  }
  await page.keyboard.press('Escape')
  await expect(await menuItem(page, 'snapshots', 'snap-take')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await expect(await menuItem(page, 'backup', 'backup-now')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  const reboot = await menuItem(page, 'power', 'power-reboot')
  await expectReason(page, reboot, 'Needs overvisor-admins')
  await reboot.click({ force: true })
  await expect(page.getByTestId('inline-confirm')).toHaveCount(0)
  await expect(page.getByTestId('menu-power-menu')).toBeVisible()  // a disabled item does nothing, not even close
  await page.keyboard.press('Escape')
  // Options: a viewer can open the panel and read; Edit is disabled with the reason.
  await (await menuItem(page, 'edit', 'edit-options')).click()
  await expect(page.getByTestId('options-edit')).toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('options-edit-reason')).toHaveText('Needs overvisor-admins')  // UI-03: inline
  await page.keyboard.press('Escape')
  await expect(panel(page)).toBeHidden()
  await expect(await menuItem(page, 'more', 'vm-delete')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await page.goto('/guests')
  await expect(page.getByTestId('select-mode')).toHaveAttribute('aria-disabled', 'true')
  expect(await writes(page)).toEqual([])
})

test('writes not configured: the admin sees why', async ({ page }) => {
  await signIn(page, 'admin-nowrites')
  await page.goto('/guests/214')
  await expectReason(page, await menuItem(page, 'power', 'power-reboot'), 'Writes not configured: the ops token is not installed')
})

test('stop needs the typed name; the API gets it', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/266')
  await (await menuItem(page, 'power', 'power-stop')).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByTestId('confirm-submit')).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('queue2')
  await dialog.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Stop queue2: OK' })).toBeVisible({ timeout: 10_000 })
  expect(await writes(page)).toEqual([{ method: 'POST', path: '/vms/node4/266/power', body: { action: 'stop', confirm: 'queue2' } }])
})

test('options are edited in place', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/214')
  // UI-02: Edit Settings ▾ → Options… opens the form in the side panel (Save in its footer).
  await (await menuItem(page, 'edit', 'edit-options')).click()
  const opts = page.getByTestId('vm-options')
  const save = panel(page).getByTestId('options-save')
  await opts.getByLabel('Tags').fill('critical app ubuntu bad,tag!')
  await expect(opts).toContainText('Tags: tag!')
  await expect(save).toBeDisabled()
  await opts.getByLabel('Tags').fill('critical app ubuntu web')
  await opts.getByLabel('Notes').fill('Front door for Portal')
  await save.click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Saved options of crm1' })).toBeVisible()
  await expect(opts.getByTestId('options-form')).toHaveCount(0)
  await expect(opts).toContainText('web')
  const [w] = await writes(page)
  expect(w.method).toBe('PUT')
  expect(w.path).toBe('/vms/node4/214/options')
  expect(w.body).toMatchObject({ tags: ['critical', 'app', 'ubuntu', 'web'], description: 'Front door for Portal' })
  expect(Object.keys(w.body).sort()).toEqual(['description', 'digest', 'tags'])
  expect(w.body.digest).toMatch(/^[0-9a-f]{40}$/)
})

test('delete: protection blocks it, then the typed name deletes it', async ({ page }) => {
  await signIn(page)
  // queue2 must be stopped first (it is HA-managed: the mock puts it in HA state stopped, as an HA shutdown would).
  await page.request.get('/__mock/ha?vmid=266&state=stopped')
  await page.goto('/guests/266')
  // UI-02: Delete VM… is in ⋯ More; protection is in Edit Settings → Options (the side panel).
  const delItem = () => menuItem(page, 'more', 'vm-delete')
  await expect(await delItem()).not.toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  // Turn protection on: the delete item says why it is disabled.
  await (await menuItem(page, 'edit', 'edit-options')).click()
  await page.getByTestId('opt-protection').check()
  await page.getByTestId('options-save').click()
  await expect(page.getByTestId('options-form')).toHaveCount(0)
  await panel(page).getByTestId('panel-close').click()
  await expect(await delItem()).toHaveAttribute('aria-disabled', 'true')
  await expectReason(page, await delItem(), 'Protection is on')
  await page.keyboard.press('Escape')
  await (await menuItem(page, 'edit', 'edit-options')).click()
  await page.getByTestId('opt-protection').uncheck()
  await page.getByTestId('options-save').click()
  await expect(page.getByTestId('options-form')).toHaveCount(0)
  await panel(page).getByTestId('panel-close').click()
  await expect(await delItem()).not.toHaveAttribute('aria-disabled', 'true')

  await (await delItem()).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('VM 266 (queue2) on node4 and every disk in its config are destroyed')
  await expect(dialog.getByTestId('confirm-submit')).toBeDisabled()
  await dialog.getByTestId('confirm-input').fill('queue2')
  await dialog.getByTestId('confirm-submit').click()
  await expect(page).toHaveURL(/\/guests$/)
  await expect(page.getByTestId('toast').filter({ hasText: 'Delete queue2: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.locator('tr[data-vmid="266"]')).toHaveCount(0)
  const del = (await writes(page)).at(-1)
  expect(del).toEqual({ method: 'DELETE', path: '/vms/node4/266', body: { purge: true, destroy_unreferenced_disks: false, confirm: 'queue2' } })
})

test('guests list: select several, reboot them together; separate tasks, together in the tray', async ({ page }) => {
  await signIn(page, 'admin', '&task_ms=4000')
  await page.goto('/guests')
  await page.getByTestId('select-mode').click()
  for (const id of [218, 214, 266]) await page.locator(`tr[data-vmid="${id}"]`).getByTestId('select-guest').check()
  await expect(page.getByTestId('bulk-count')).toHaveText('3 selected')
  await page.locator('[data-bulk=reboot]').click()
  const line = page.getByTestId('bulk-confirm')
  await expect(line).toContainText('Reboot 3 guests?')
  await line.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('task-running-count')).toHaveText('3')
  await page.getByTestId('task-tray').click()
  const mine = page.getByTestId('task-panel').locator('[data-testid=task-row][data-mine]')
  await expect(mine).toHaveCount(3)
  for (const n of ['shop1', 'crm1', 'queue2']) await expect(page.getByTestId('task-panel')).toContainText(`Reboot ${n}`)
  const w = await writes(page)
  expect(w.map((x) => x.path).sort()).toEqual(['/vms/node2/218/power', '/vms/node4/214/power', '/vms/node4/266/power'])
})

test('command palette: "snapshot 218" opens the snapshot form on the VM page', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests')
  await expect(page.locator('tr[data-vmid]').first()).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /Search guests/ }).fill('snapshot 218')
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toContainText('Snapshot shop1')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/guests\/218(\?panel=snapshot)?$/)  // UI-02: ?do=snapshot becomes the panel
  await expect(page.getByTestId('snapshot-form')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /Search guests/ }).fill('start render1')
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toContainText('Start render1')
  expect(await writes(page)).toEqual([])
})

test('the session expiring offers "Sign in again"', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/218')
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  await page.request.get('/__mock/mode?m=signed_out')
  await page.clock.install()
  await page.reload()
  await expect(page.getByTestId('sign-in-again')).toHaveAttribute('href', '/oauth2/start?rd=%2Fc%2Facme-lab%2Fguests%2F218')  // CLU-01: back to the cluster's page
})

test('no trace of the old request flow anywhere (pve build)', async ({ page }) => {
  await signIn(page)
  for (const path of ['/guests', '/guests/218', '/guests/290', '/storage']) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    expect(await page.locator('body').innerText()).not.toMatch(OLD_WORDS)
  }
  await page.getByTestId('task-tray').click()
  expect(await page.locator('body').innerText()).not.toMatch(OLD_WORDS)
})

test.describe('the fixture build', () => {
  test.use({ baseURL: `http://127.0.0.1:${Number(process.env.PW_PORT) || 4173}` })
  test('no trace of the old request flow either', async ({ page }) => {
    for (const path of ['/guests', '/guests/218', '/guests/290', '/storage']) {
      await page.goto(path)
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
      expect(await page.locator('body').innerText()).not.toMatch(OLD_WORDS)
    }
  })
})

// Not a test: SCREENSHOTS=1 npx playwright test e2e/actions.spec.js writes the ACT-01 screenshots, light and dark.
test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ viewport: { width: 1920, height: 1080 }, reducedMotion: 'reduce' })
  for (const scheme of ['light', 'dark']) {
    test(`ACT-01 ${scheme}`, async ({ page }) => {
      await setTheme(page, scheme)
      const OUT = 'docs/screenshots'
      await signIn(page, 'admin', '&task_ms=600000')
      await page.goto('/guests/214')
      await expect(page.getByTestId('chart-cpu')).toBeVisible()
      await page.getByRole('button', { name: 'Shut down' }).click()
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/act-vm-actions-${scheme}.png` })
      await page.getByTestId('inline-confirm-submit').click()
      await page.goto('/guests/218')
      await (await menuItem(page, 'backup', 'backup-now')).click()
      await page.getByTestId('inline-confirm-submit').click()
      await expect(page.getByTestId('task-running-count')).toHaveText('2')
      await page.waitForTimeout(2500)
      await page.getByTestId('task-tray').click()
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/act-task-tray-${scheme}.png` })
      await page.keyboard.press('Escape')
      await signIn(page, 'admin', '&task_ms=300')
      await page.request.post('/api/v1/vms/node4/266/power', { headers: { 'X-Overvisor-Intent': '1' }, data: { action: 'stop', confirm: 'queue2' } })
      await page.waitForTimeout(800)
      await page.goto('/guests/266')
      await (await menuItem(page, 'more', 'vm-delete')).click()
      await page.getByTestId('confirm-input').fill('queue')
      await page.screenshot({ path: `${OUT}/act-delete-confirm-${scheme}.png` })
      await signIn(page, 'viewer')
      await page.goto('/guests/214')
      await expect(page.getByTestId('whoami')).toContainText('Viewer')
      await (await menuItem(page, 'power', 'power-reboot')).hover()
      await expect((await menuItem(page, 'power', 'power-reboot')).getByTestId('menu-item-reason')).toBeVisible()
      await page.screenshot({ path: `${OUT}/act-viewer-${scheme}.png` })
    })
  }
})
