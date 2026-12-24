// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02 review: probes of the side panel's deep links, nested dialogs,
// dirty guard and the Overview fit. Tests named "FINDING" each prove a problem that
// was found and is now fixed.
// The pve build against the mock API (e2e/mock-api.mjs), as e2e/ui02.spec.js.
import { expect, menuItem, panel, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin', taskMs = 600) {
  await page.goto(`/__mock/session?role=${role}&task_ms=${taskMs}`)
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

// ---- FINDING M1: Esc inside a dialog opened from a side panel (HA panel) ----

test('FINDING M1: Esc in the HA panel\'s "Remove from HA" dialog closes only that dialog, not the side panel', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210?panel=ha')
  await expect(panel(page).getByTestId('panel-title')).toHaveText('High availability · erp1')
  await panel(page).getByTestId('ha-remove').click()
  const dlg = page.getByTestId('ha-remove-dialog')
  await expect(dlg).toBeVisible()
  await page.keyboard.press('Escape')
  // ACT-01/OPS-01 behaviour (main): Esc closes the dialog and leaves you where you were.
  await expect(dlg).toBeHidden()
  await expect(panel(page)).toBeVisible()          // the side panel must not close too
  await expect(page).toHaveURL(/\?panel=ha$/)
  expect((await writes(page)).filter((w) => w.path.includes('/ha/'))).toEqual([])
})

test('FINDING M1b: Esc in the HA "Change" dialog after editing a field closes that dialog', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210?panel=ha')
  await panel(page).getByTestId('ha-change').click()
  const dlg = page.getByRole('dialog').filter({ has: page.getByRole('heading', { name: /HA/ }) }).last()
  await expect(dlg).toBeVisible()
  // edit a field of the change form (an input event bubbles to the side panel and marks it dirty)
  await dlg.locator('input[type=number]').first().fill('3')
  await page.keyboard.press('Escape')
  // before the fix: the native cancel of the inner dialog is prevented by the side panel's onCancel (React bubbles
  // `cancel` through the component tree), so the dialog stays open and the "Discard?" bar appears in the inert panel
  await expect(dlg).toBeHidden({ timeout: 2000 })
})

// ---- deep links cannot skip a typed confirmation (pass: evidence) ----

test('deep link ?panel=hw-detach on the boot disk opens the typed-name confirm, submit disabled until typed', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210?panel=hw-detach&row=disk:scsi0')
  const submit = panel(page).getByTestId('confirm-submit')
  await expect(submit).toBeVisible()
  await expect(submit).toBeDisabled()
  await expect(panel(page).getByTestId('confirm-input')).toBeVisible()
  await page.keyboard.press('Enter')
  await expect(submit).toBeDisabled()
  expect((await writes(page)).filter((w) => w.path.startsWith('/vms/node5/210'))).toEqual([])
})

test('deep link ?panel=delete / ?panel=convert on a running VM say why and show no form', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210?panel=delete')
  await expect(panel(page).getByTestId('panel-unavailable')).toContainText('Shut it down first')
  await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
  await page.goto('/guests/210?panel=convert')
  await expect(panel(page).getByTestId('panel-unavailable')).toContainText('Shut it down first')
})

test('deep link ?panel=rollback keeps the typed name', async ({ page }) => {
  await signIn(page)
  await page.request.post('/api/v1/vms/node2/218/snapshots', { headers: { 'X-Overvisor-Intent': '1' }, data: { name: 'review_snap' } })
  const snap = 'review_snap'
  await expect(async () => {
    await page.goto('/guests/218/snapshots')
    await expect(page.locator('[data-snapshot=review_snap]')).toBeVisible({ timeout: 1000 })
  }).toPass({ timeout: 15_000 })
  await page.goto(`/guests/218?panel=rollback&snap=${encodeURIComponent(snap)}`)
  const submit = panel(page).getByTestId('confirm-submit')
  await expect(submit).toBeDisabled()
  await panel(page).getByTestId('confirm-input').fill('shop1')
  await expect(submit).toBeEnabled()
})

test('a viewer: deep links to destructive panels show the reason, never a live form', async ({ page }) => {
  await signIn(page, 'viewer')
  await page.goto('/guests/210?panel=hw-detach&row=disk:scsi0')
  await expect(panel(page)).toBeVisible()
  await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
  await page.goto('/guests/210?panel=delete')
  await expect(panel(page).getByTestId('panel-unavailable')).toBeVisible()
  await page.goto('/guests/210?panel=snapshot')
  await expect(panel(page).getByTestId('inline-confirm-submit')).toHaveCount(0)
  await page.goto('/guests/210?panel=options')
  await expect(panel(page).getByTestId('options-form')).toHaveCount(0)
})

// ---- FINDING M2: the panel's own links; Esc on a row form (passes) ----

async function editScsi0InStoragePanel(page) {
  await page.goto('/guests/210?panel=storage')
  const row = panel(page).getByTestId('hw-row-disk:scsi0')
  await row.getByTestId('row-menu').click()
  await page.getByTestId('row-menu-menu').getByTestId('row-edit').click()
  const form = panel(page).locator('form[id^="hw-form-"]').first()
  await expect(form).toBeVisible()
  return form
}

test('FINDING M2: an in-panel "Add hard disk" link with an unsaved edit asks first (it drops the edit)', async ({ page }) => {
  await signIn(page)
  const form = await editScsi0InStoragePanel(page)
  const sel = form.locator('select').first()
  const values = await sel.locator('option').evaluateAll((os) => os.map((o) => o.value))
  const now = await sel.inputValue()
  await sel.selectOption(values.find((v) => v !== now))
  await expect(panel(page)).toHaveAttribute('data-dirty', 'true')
  await panel(page).getByTestId('hw-link-add-disk').click()
  // Esc, ✕, Cancel and a click outside all ask "Discard your unsaved changes?"; this link does not
  await expect(page.getByTestId('panel-discard')).toBeVisible({ timeout: 2000 })
})

test('Esc on an open (unchanged) row form cancels that form, not the whole panel (VM-01 behaviour; passes)', async ({ page }) => {
  await signIn(page)
  const form = await editScsi0InStoragePanel(page)
  await form.locator('select').first().focus()
  await page.keyboard.press('Escape')
  await expect(panel(page)).toBeVisible()
  await expect(form).toBeHidden()
})

test('FINDING L: ?panel=add-tpm on a VM that already has a TPM shows the menu\'s reason, not the add form', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210')
  await expect(await menuItem(page, 'add', 'add-tpmstate0')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await page.goto('/guests/210?panel=add-tpm')
  await expect(panel(page)).toBeVisible()
  await expect(panel(page).locator('[data-testid="hw-form-add:tpmstate0"]')).toHaveCount(0, { timeout: 3000 })
})

// ---- dirty guard (pass: evidence) ----

test('Options panel: Esc with an edited name asks before discarding', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210')
  await (await menuItem(page, 'edit', 'edit-options')).click()
  await page.locator('#opt-name').fill('erp1-x')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('panel-discard')).toBeVisible()
  await page.getByTestId('panel-keep').click()
  await expect(page.locator('#opt-name')).toHaveValue('erp1-x')
})

// ---- Overview fit for other VMs (the order names erp1; these are informational) ----

for (const vmid of [218, 214, 290]) {
  test(`Overview of VM ${vmid} at 1920×940 (page area of a 1080p screen)`, async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 940 })
    await signIn(page)
    await page.goto(`/guests/${vmid}`)
    await expect(page.getByTestId('vm-overview')).toBeVisible()
    await page.waitForTimeout(800)
    const { sh, ih } = await page.evaluate(() => ({ sh: document.scrollingElement.scrollHeight, ih: window.innerHeight }))
    test.info().annotations.push({ type: 'fit', description: `${vmid}: scrollHeight ${sh}, innerHeight ${ih}` })
    expect(sh).toBeLessThanOrEqual(ih)
  })
}
