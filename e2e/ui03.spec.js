// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-03: a disabled action always says why, inline; a blocked Create is never silent. Someone
// filled in New template for Windows 11 (VM 903), clicked Create template, and nothing happened: the button was
// disabled with its reason only in a hover tooltip. These run the pve build against the mock API (as prov.spec.js).
//   - each submit flow: blocked → the reason is visible without hover (no tooltip), a click moves focus to the first
//     problem and sends nothing; valid → the request is sent;
//   - Planning… spins and the button enables itself; a refused plan shows the API's message at the button;
//   - the Windows 11 template exactly as it was filled in reaches an enabled Create template and is created.
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin', ms = 300) {
  await page.goto(`/__mock/session?role=${role}&task_ms=${ms}`)
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const plans = []

/** The reason under a button: visible, no tooltip anywhere, and it is the button's description. */
async function expectInlineReason(page, testid, text) {
  const button = page.getByTestId(testid)
  const reason = page.getByTestId(`${testid}-reason`)
  await expect(button).toHaveAttribute('aria-disabled', 'true')
  await expect(reason).toBeVisible()
  await expect(reason).toContainText(text)
  await expect(page.getByRole('tooltip')).toHaveCount(0)
  const id = await reason.getAttribute('id')
  await expect(button).toHaveAttribute('aria-describedby', new RegExp(`(^| )${id.replace(/[:]/g, '\\:')}( |$)`))
  await expect(button).toHaveAccessibleDescription(new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
}

test.beforeEach(({ page }) => {
  plans.length = 0
  page.on('request', (r) => { if (r.method() === 'POST' && /\/plan$/.test(r.url())) plans.push(r.url()) })
})

test('New template, Windows 11 as it was filled in (win11, an ISO, VM ID 903): Create template enables and creates', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/template')
  await page.getByTestId('vm-ostype').selectOption('win11')
  await page.getByTestId('iso-search').fill('win2025')
  await page.getByTestId('iso-option').first().click()
  await page.getByTestId('vm-id').fill('903')
  await page.getByTestId('vm-name').fill('win11-tpl')
  // PROV-02: New template makes a build VM to install first unless "Convert immediately" is ticked; these tests are
  // about the convert-now create (a job), so tick it. Their assertions are UI-03's, unchanged.
  await page.getByTestId('vm-convert-now').check()
  // the Windows defaults, and no field errors
  await expect(page.getByTestId('vm-bios')).toHaveValue('ovmf')
  await expect(page.getByTestId('vm-efi')).toBeChecked()
  await expect(page.getByTestId('vm-tpm')).toBeChecked()
  await expect(page.getByTestId('form-errors')).toHaveCount(0)
  const submit = page.getByTestId('create-submit')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('create-submit-reason')).toHaveCount(0)
  await expect(page.getByTestId('summary-vmid')).toHaveText('903')
  const params = page.getByTestId('create-params')
  await expect(params.locator('[data-param=machine]')).toHaveText('q35')
  await expect(params.locator('[data-param=efidisk0]')).toContainText('efitype=4m')
  await expect(params.locator('[data-param=tpmstate0]')).toContainText('version=v2.0')
  await submit.click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  await expect(page.getByTestId('job-page')).toHaveAttribute('data-status', 'ok', { timeout: 15_000 })
  const sent = await writes(page)
  expect(sent).toHaveLength(1)
  expect(sent[0]).toMatchObject({ method: 'POST', path: '/vms', body: { vmid: 903, name: 'win11-tpl', ostype: 'win11', as_template: true, bios: 'ovmf', machine: 'q35' } })
})

// Reported: "I think it was choosing files-smb". files-smb is CIFS, content images, shared, on node2-4 (the
// example data has it exactly so). Chosen for the disk, the EFI disk and the TPM state it is a valid form and a
// valid plan: nothing blocks Create template, and the create goes out with it.
test('New template, Windows 11 on files-smb (CIFS) for disk, EFI and TPM: nothing blocks Create template', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/template')
  await page.getByTestId('vm-ostype').selectOption('win11')
  await page.getByTestId('iso-search').fill('win2025')
  await page.getByTestId('iso-option').first().click()
  await page.getByTestId('vm-id').fill('903')
  await page.getByTestId('vm-name').fill('win11-template')
  // PROV-02: New template makes a build VM to install first unless "Convert immediately" is ticked; these tests are
  // about the convert-now create (a job), so tick it. Their assertions are UI-03's, unchanged.
  await page.getByTestId('vm-convert-now').check()
  await page.locator('[data-testid=disk-row] select:has(option[value="files-smb"])').first().selectOption('files-smb')
  await page.locator('#vm-efi-storage').selectOption('files-smb')
  await page.locator('#vm-tpm-storage').selectOption('files-smb')
  const params = page.getByTestId('create-params')
  await expect(params.locator('[data-param=scsi0]')).toHaveText('files-smb:80,discard=on,iothread=1', { timeout: 10_000 })
  await expect(params.locator('[data-param=efidisk0]')).toHaveText('files-smb:1,efitype=4m,pre-enrolled-keys=1')
  await expect(params.locator('[data-param=tpmstate0]')).toHaveText('files-smb:1,version=v2.0')
  await expect(page.getByTestId('form-errors')).toHaveCount(0)
  await expect(page.locator('[data-testid=disk-row] [data-testid=hw-notes] [role=alert]')).toHaveCount(0)
  const submit = page.getByTestId('create-submit')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  await submit.click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  const sent = await writes(page)
  expect(sent).toHaveLength(1)
  expect(sent[0].body).toMatchObject({ vmid: 903, as_template: true, disks: [{ storage: 'files-smb' }], efidisk: { storage: 'files-smb' }, tpm: { storage: 'files-smb' } })
})

test('New template: a name Proxmox refuses blocks Create; the reason shows without hover; a click goes to the name', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/template')
  await page.getByTestId('vm-ostype').selectOption('win11')
  await page.getByTestId('vm-id').fill('903')
  await page.getByTestId('vm-name').fill('Windows 11 template')
  await expectInlineReason(page, 'create-submit', 'Name: letters, digits and -')
  await page.mouse.move(0, 0)
  // focus is somewhere else; the page is scrolled to the button
  await page.getByTestId('create-submit').scrollIntoViewIfNeeded()
  await page.getByTestId('create-submit').click({ force: true })
  await expect(page.locator('#vm-name')).toBeFocused()
  await expect(page.locator('#vm-name')).toBeInViewport()
  expect(await writes(page)).toEqual([])
  // Enter on the focused button does the same (keyboard)
  await page.getByTestId('create-submit').focus()
  await page.keyboard.press('Enter')
  await expect(page.locator('#vm-name')).toBeFocused()
  await page.locator('#vm-name').fill('win11-tpl')
  await expect(page.getByTestId('create-submit')).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
})

test('New VM: blocked by missing fields → the first one on the page gets focus; Planning… spins; then Create sends', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/vm')
  await expectInlineReason(page, 'create-submit', '2 problems to fix first')
  await page.getByTestId('create-submit').click({ force: true })
  await expect(page.locator('#vm-name')).toBeFocused() // Name comes before ISO on the page
  await page.locator('#vm-name').fill('lab-ui03')
  await page.getByTestId('create-submit').click({ force: true })
  await expect(page.locator('#vm-iso')).toBeFocused() // now the ISO is the first problem
  await expect(page.locator('#vm-iso')).toBeInViewport()
  // Slow the plan down so "Planning…" can be seen: a spinner in the button, the reason says what it waits for
  await page.route('**/vms/plan', async (route) => { await new Promise((r) => setTimeout(r, 1200)); await route.continue() })
  await page.getByTestId('iso-search').fill('ubuntu-26')
  await page.getByTestId('iso-option').first().click()
  const submit = page.getByTestId('create-submit')
  await expect(submit).toHaveAttribute('data-block', 'planning')
  await expect(submit.getByTestId('spinner')).toBeVisible()
  await expect(page.getByTestId('create-submit-reason')).toContainText('Planning')
  // a click while planning sends nothing and keeps the reason in view
  await submit.click({ force: true })
  await expect(page.getByTestId('create-submit-reason')).toBeFocused()
  expect(await writes(page)).toEqual([])
  // the plan arrives: the button enables itself
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
  await expect(submit.getByTestId('spinner')).toHaveCount(0)
  await submit.click()
  await expect(page).toHaveURL(/\/guests\/\d+$/)
  const sent = await writes(page)
  expect(sent).toHaveLength(1)
  expect(sent[0]).toMatchObject({ method: 'POST', path: '/vms', body: { name: 'lab-ui03' } })
})

test('New VM: a refused plan shows the API message at the button; a click goes to it', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/vm')
  await page.locator('#vm-name').fill('lab-big')
  await page.getByTestId('iso-search').fill('ubuntu-26')
  await page.getByTestId('iso-option').first().click()
  const node = await page.getByTestId('vm-node-select').locator('option').nth(1).getAttribute('value')
  await page.getByTestId('vm-node-select').selectOption(node)
  await page.getByTestId('vm-memory').fill('4194304')
  const submit = page.getByTestId('create-submit')
  await expect(submit).toHaveAttribute('data-block', 'refused', { timeout: 10_000 })
  await expectInlineReason(page, 'create-submit', 'The API refused the plan:')
  await expect(page.getByTestId('plan-error')).toContainText('memory')
  await submit.click({ force: true })
  await expect(page.getByTestId('create-submit-reason')).toBeFocused()
  expect(await writes(page)).toEqual([])
})

test('Deploy from template: blocked → reason inline, a click focuses the field; valid → the deploy is sent', async ({ page }) => {
  await signIn(page)
  await page.goto('/deploy?template=901')
  await page.locator('[data-testid=template-card][data-vmid="901"]').click()
  await page.getByTestId('dep-count').fill('11')
  await expectInlineReason(page, 'deploy-submit', 'problem')
  await page.getByTestId('deploy-submit').click({ force: true })
  await expect(page.locator('#dep-count')).toBeFocused()
  await expect(page.locator('#dep-count')).toBeInViewport()
  expect(await writes(page)).toEqual([])
  await page.locator('#dep-count').fill('1')
  await page.getByTestId('dep-pattern').fill('lab-ui03-{n}')
  const submit = page.getByTestId('deploy-submit')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
  await submit.click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  expect((await writes(page)).some((w) => /\/deploy$/.test(w.path))).toBe(true)
})

test('A viewer sees why inline under Create and Deploy; nothing on hover is needed', async ({ page }) => {
  await signIn(page, 'viewer')
  await page.goto('/new/template')
  await page.locator('#vm-name').fill('x1')
  await expectInlineReason(page, 'create-submit', 'Needs overvisor-admins')
  await page.getByTestId('create-submit').click({ force: true })
  await expect(page.getByTestId('create-submit-reason')).toBeFocused()
  await page.goto('/deploy?template=901')
  await page.locator('[data-testid=template-card][data-vmid="901"]').click()
  await expectInlineReason(page, 'deploy-submit', 'Needs overvisor-admins')
  expect(plans).toEqual([]) // a viewer's form is not planned
})

test('No hover-only reasons: every aria-disabled button on these pages has a visible description', async ({ page }) => {
  let seen = 0
  for (const role of ['admin', 'viewer']) {
    await signIn(page, role)
    for (const path of ['/new/vm', '/new/template', '/deploy?template=901', '/guests/210', '/ha', '/guests']) {
      await page.goto(path)
      await page.waitForLoadState('networkidle')
      seen += await page.locator('button[aria-disabled=true]:visible').count()
      const missing = await page.evaluate(() => [...document.querySelectorAll('button[aria-disabled=true]')]
        .filter((b) => b.getClientRects().length && !b.closest('[role=menu]'))
        .filter((b) => {
          const ids = (b.getAttribute('aria-describedby') ?? '').split(' ').filter(Boolean)
          // UI-03 review F5: the Tooltip keeps an sr-only (1x1 px) copy of its text in aria-describedby; that is not shown
          const shown = (el) => !!el && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && !el.closest('.sr-only') && el.getBoundingClientRect().width > 2
          return !ids.some((id) => { const el = document.getElementById(id); return shown(el) && el.textContent.trim() && !el.closest('[role=tooltip]') })
        })
        .map((b) => b.dataset.testid ?? b.getAttribute('aria-label') ?? b.textContent.trim()))
      expect(missing, `${role} ${path}`).toEqual([])
    }
  }
  expect(seen).toBeGreaterThan(10) // the check looked at real disabled buttons
})

// Not a test: SCREENSHOTS=1 npx playwright test e2e/ui03.spec.js writes the UI-03 screenshots, light and dark.
test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })
  for (const scheme of ['light', 'dark']) {
    test(`UI-03 ${scheme}`, async ({ page }) => {
      await setTheme(page, scheme)
      const OUT = 'docs/screenshots'
      await signIn(page)
      await page.goto('/new/template')
      await page.getByTestId('vm-ostype').selectOption('win11')
      await page.getByTestId('vm-id').fill('903')
      await page.getByTestId('vm-name').fill('Windows 11 template')
      await page.getByTestId('create-submit').click({ force: true })
      await page.getByTestId('create-submit').scrollIntoViewIfNeeded()
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/ui03-blocked-create-${scheme}.png` })
      await page.locator('#vm-name').fill('win11-tpl')
      await page.getByTestId('iso-search').fill('win2025')
      await page.getByTestId('iso-option').first().click()
      await page.route('**/vms/plan', async (route) => { await new Promise((r) => setTimeout(r, 5000)); await route.continue() })
      await page.getByTestId('vm-id').fill('9102')
      await page.getByTestId('create-submit').scrollIntoViewIfNeeded()
      await expect(page.getByTestId('create-submit')).toHaveAttribute('data-block', 'planning')
      await page.screenshot({ path: `${OUT}/ui03-planning-${scheme}.png` })
      await page.unroute('**/vms/plan')
      await page.getByTestId('vm-id').fill('903')
      await expect(page.getByTestId('create-submit')).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
      await page.getByTestId('create-submit').scrollIntoViewIfNeeded()
      await page.screenshot({ path: `${OUT}/ui03-ready-${scheme}.png` })
      await signIn(page, 'viewer')
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto('/deploy?template=901')
      await page.locator('[data-testid=template-card][data-vmid="901"]').click()
      await page.getByTestId('deploy-submit').scrollIntoViewIfNeeded()
      await page.screenshot({ path: `${OUT}/ui03-viewer-deploy-phone-${scheme}.png` })
    })
  }
})
