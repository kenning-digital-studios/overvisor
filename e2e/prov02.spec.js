// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-02: "New template" builds a VM to install first (template-build), the virtio-win drivers CD, Convert to
// template from a template-build VM, and Convert to VM (refused on base images, done on LVM thick: VM 903's shape,
// fixtures/synthetic/vm903_config.json). The pve build against e2e/mock-api.mjs + e2e/mock-prov.mjs.
import { expect, menuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin', ms = 400) {
  await page.goto(`/__mock/session?role=${role}&task_ms=${ms}`)
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const template903 = (page, storage = '') => page.request.get(`/__mock/template903${storage ? `?storage=${storage}` : ''}`)

async function newWindowsTemplate(page, name) {
  await page.goto('/guests')
  await page.getByTestId('new-menu').click()
  await expect(page.getByTestId('new-template')).toContainText('A VM to install and generalise, then convert')
  await page.getByTestId('new-template').click()
  await expect(page).toHaveURL(/\/new\/template$/)
  await page.getByTestId('vm-name').fill(name)
  await page.getByTestId('iso-search').fill('win2025')
  await page.getByTestId('iso-option').first().click()
  await expect(page.getByTestId('vm-ostype')).toHaveValue('win11')
}

test('New template with an ISO: a template-build VM with the drivers CD, its steps, then Convert to template', async ({ page }) => {
  await signIn(page)
  await newWindowsTemplate(page, 'win11-build')
  // Windows: the drivers CD is on by default, with the virtio-win ISO the node reaches.
  await expect(page.getByTestId('vm-virtio-on')).toBeChecked()
  await expect(page.getByTestId('vm-virtio-iso')).toHaveValue('local:iso/virtio-win-0.1.285.iso')
  await expect(page.getByTestId('vm-convert-now')).not.toBeChecked()
  const params = page.getByTestId('create-params')
  await expect(params.locator('[data-param=ide0]')).toHaveText('local:iso/virtio-win-0.1.285.iso,media=cdrom')
  await expect(params.locator('[data-param=boot]')).toHaveText('order=scsi0;ide2;net0')  // never the drivers CD
  await expect(params.locator('[data-param=tags]')).toHaveText('template-build')
  // Re-review RR1: no ms-cert field and none sent: Proxmox marks the certificates it enrolled itself.
  await expect(page.getByTestId('vm-ms-cert')).toHaveCount(0)
  await expect(params.locator('[data-param=efidisk0]')).toHaveText('files-smb:1,efitype=4m,pre-enrolled-keys=1')
  await expect(page.getByTestId('create-summary')).toContainText('tagged template-build: install and generalise it, then More → Convert to template')
  await expect(page.getByTestId('plan-warnings')).toHaveCount(0)
  await expect(page.getByTestId('create-submit')).toContainText('Create build VM')

  // Untick the drivers CD: the plan warns, and says where the ISO is.
  await page.getByTestId('vm-virtio-on').uncheck()
  await expect(page.getByTestId('plan-warnings')).toContainText('Windows setup has no driver for the VirtIO SCSI disk or the VirtIO network card')
  await expect(page.getByTestId('plan-warnings')).toContainText('virtio-win-0.1.285.iso is on local')
  await expect(params.locator('[data-param=ide0]')).toHaveCount(0)
  await page.getByTestId('vm-virtio-on').check()
  await expect(params.locator('[data-param=ide0]')).toBeVisible()

  const vmid = await page.getByTestId('summary-vmid').textContent()
  await page.getByTestId('create-submit').click()
  // A task, not a job: the VM's page, with the steps.
  await expect(page).toHaveURL(new RegExp(`/guests/${vmid}$`))
  await expect(page.getByTestId('toast').filter({ hasText: 'to build a template' })).toBeVisible()
  await expect(page.getByTestId('toast').filter({ hasText: 'Create win11-build: OK' })).toBeVisible({ timeout: 10_000 })
  const banner = page.getByTestId('template-build-banner')
  await expect(banner).toBeVisible()
  await expect(page.getByTestId('template-build-steps')).toContainText('sysprep /generalize /oobe /shutdown')
  await expect(page.getByTestId('template-build-steps')).toContainText('More → Convert to template.')
  await expect(page.getByTestId('vm-actions')).toBeVisible()  // an ordinary VM: Power, Edit Settings, …
  await expect(page.getByTestId('template-banner')).toHaveCount(0)
  // RR1: the stored marker (the mock sets ms-cert=2023k as pve 9.3.1 does) is shown read-only on the Hardware tab.
  await page.getByTestId('vm-tabs').locator('[data-tab=hardware]').click()
  await expect(page.getByTestId('hw-row-special:efidisk0')).toContainText('keys enrolled · Microsoft certificates 2023k')
  const sent = await writes(page)
  expect(sent).toHaveLength(1)
  expect(JSON.stringify(sent[0].body)).not.toContain('ms_cert')
  expect(sent[0].body).toMatchObject({ as_template: true, virtio_iso: 'local:iso/virtio-win-0.1.285.iso' })
  expect(sent[0].body.convert_now).toBeUndefined()

  // (Installing and generalising happen in the guest.) Convert to template from the banner.
  await page.getByTestId('build-convert').click()
  await expect(page.getByTestId('convert-build-tag')).toContainText('template-build becomes template once the conversion has finished')
  await page.getByTestId('confirm-input').fill('win11-build')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Convert win11-build to a template: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('template-banner')).toBeVisible()
  await expect(page.getByTestId('template-build-banner')).toHaveCount(0)
  await expect(page.getByLabel('Tags')).toContainText('template')
  await expect(page.getByLabel('Tags')).not.toContainText('template-build')
  // Review R4: the tag changed in a job step after the template task ended (template, then tags).
  await expect.poll(async () => {
    const jobs = (await (await page.request.get('/api/v1/jobs')).json()).data
    const j = jobs.find((x) => x.kind === 'convert-template' && x.chains[0].vmid === Number(vmid))
    return j && [j.status, ...j.chains[0].steps.map((x) => `${x.key}:${x.status}`)].join(' ')
  }).toBe('ok template:ok tags:ok')

  // Its disks were on local-lvm (LVM-thin): now base images, so Convert to VM says no, inline, with the way out.
  // Review L3: the banner says so up front.
  await expect(page.getByTestId('template-banner')).toContainText('it cannot be converted back to a VM: its disks (')
  await expect(page.getByTestId('template-banner')).toContainText('are base images, which linked clones may share. To install or change it, deploy a full clone.')
  await page.getByTestId('template-convert-vm').click()
  const refused = page.getByTestId('convert-vm-refused')
  await expect(refused).toBeVisible()
  await expect(page.getByTestId('convert-vm-reasons')).toContainText('is a base image')
  await expect(refused).toContainText('Deploy from template with a full clone')
  await page.getByTestId('convert-vm-deploy').click()
  await expect(page).toHaveURL(new RegExp(`/deploy\\?template=${vmid}$`))
})

test('Re-review RR3: the tag step failed: the template banner says so and Tag as template retries it in one click', async ({ page }) => {
  await signIn(page)
  await page.request.get('/__mock/retag-fail')
  await newWindowsTemplate(page, 'win11-retag')
  const vmid = await page.getByTestId('summary-vmid').textContent()
  await page.getByTestId('create-submit').click()
  await expect(page).toHaveURL(new RegExp(`/guests/${vmid}$`))
  await expect(page.getByTestId('toast').filter({ hasText: 'Create win11-retag: OK' })).toBeVisible({ timeout: 10_000 })
  await page.getByTestId('build-convert').click()
  await page.getByTestId('confirm-input').fill('win11-retag')
  await page.getByTestId('confirm-submit').click()
  await expect.poll(async () => {
    const jobs = (await (await page.request.get('/api/v1/jobs')).json()).data
    const j = jobs.find((x) => x.kind === 'convert-template' && x.chains[0].vmid === Number(vmid))
    return j && [j.status, ...j.chains[0].steps.map((x) => `${x.key}:${x.status}`)].join(' ')
  }, { timeout: 10_000 }).toBe('failed template:ok tags:failed')
  const jobs = (await (await page.request.get('/api/v1/jobs')).json()).data
  expect(jobs.find((x) => x.kind === 'convert-template').chains[0].steps[1].detail).toContain("the Template banner's Tag as template button retries the tag")
  // A template now, still tagged template-build: said inline in the Template banner, with the one-click retag.
  await page.reload()
  await expect(page.getByTestId('template-banner')).toBeVisible()
  const retag = page.getByTestId('template-retag')
  await expect(retag).toContainText('Its tag is still template-build: the retag after Convert to template did not finish.')
  await expect(retag).toContainText('(tags become: template)')
  await page.request.get('/__mock/retag-fail?on=0')
  const before = (await writes(page)).length
  await page.getByTestId('template-retag-button').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Tagged win11-retag template' })).toBeVisible()
  await expect(retag).toHaveCount(0)
  const sent = (await writes(page)).slice(before)
  expect(sent).toHaveLength(1)
  expect(sent[0].path).toMatch(new RegExp(`/vms/node\\d/${vmid}/options$`))
  expect(sent[0].body).toMatchObject({ tags: ['template'] })
  expect(sent[0].body.digest).toBeTruthy()
})

test('Convert to VM: VM 903 on LVM thick, the exact call, typed name, then a VM with Edit Settings', async ({ page }) => {
  await signIn(page)
  await template903(page)
  await page.goto('/guests/903')
  const banner = page.getByTestId('template-banner')
  await expect(banner).toContainText('Its hardware is read-only here: to install or change it, Convert to VM where its disks allow it (then Convert to template again), otherwise deploy a full clone.')
  await expect(page.getByTestId('vm-actions')).toHaveCount(0)
  // More → Convert to VM… (the banner's button opens the same panel).
  await (await menuItem(page, 'more', 'vm-convert-vm')).click()
  const call = page.getByTestId('convert-vm-call')
  await expect(call.locator('[data-param=delete]')).toHaveText('template')
  await expect(call.locator('[data-param=tags]')).toHaveText('windows')
  await expect(call.locator('[data-param=digest]')).toHaveText('0903aaaabbbbccccddddeeeeffff000011112222')
  await expect(page.getByTestId('convert-vm-dialog')).toContainText('san-vm:vm-903-disk-1.qcow2')
  const submit = page.getByTestId('confirm-submit')
  await expect(submit).toBeDisabled()
  await page.getByTestId('confirm-input').fill('win11-template')
  await submit.click()
  await expect(page.getByTestId('toast').filter({ hasText: 'win11-template is a VM again' })).toBeVisible()
  // The page shows the VM: the action bar with Edit Settings, no template banner.
  await expect(page.getByTestId('template-banner')).toHaveCount(0)
  await expect(page.getByTestId('vm-actions')).toBeVisible()
  const edit = await menuItem(page, 'edit', 'edit-cpu')
  await expect(edit).not.toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  expect((await writes(page)).at(-1)).toEqual({ method: 'POST', path: '/vms/node4/903/convert-to-vm', body: { confirm: 'win11-template' } })
})

test('Convert to VM refused on base images: the reasons in the panel, not on hover; viewers see why in the menu', async ({ page }) => {
  await signIn(page)
  await template903(page, 'local-lvm')
  await page.goto('/guests/903?panel=convert-vm')
  await expect(page.getByTestId('convert-vm-reasons').locator('li')).toHaveCount(3)
  await expect(page.getByTestId('convert-vm-reasons')).toContainText('scsi0 (local-lvm:base-903-disk-1, lvmthin) is a base image')
  await expect(page.getByTestId('confirm-submit')).toHaveCount(0)
  expect((await writes(page)).filter((w) => w.path.includes('convert-to-vm') && !w.path.endsWith('/plan'))).toEqual([])
  await signIn(page, 'viewer')
  await template903(page)
  await page.goto('/guests/903')
  const item = await menuItem(page, 'more', 'vm-convert-vm')
  await expect(item).toHaveAttribute('aria-disabled', 'true')
  await expect(item.getByTestId('menu-item-reason')).toContainText('Needs overvisor-admins')
})

test.describe('phone width', () => {
  test.use({ viewport: { width: 390, height: 844 } })
  test('the template-build banner and the Convert to VM panel have no horizontal scroll', async ({ page }) => {
    await signIn(page)
    await template903(page)
    for (const path of ['/new/template', '/guests/903', '/guests/903?panel=convert-vm']) {
      await page.goto(path)
      await page.waitForTimeout(400)
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      expect(over, path).toBeLessThanOrEqual(0)
    }
  })
})

// SCREENSHOTS=1 npx playwright test e2e/prov02.spec.js writes the PROV-02 screenshots, light and dark.
test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ viewport: { width: 1920, height: 1080 }, reducedMotion: 'reduce' })
  for (const scheme of ['light', 'dark']) {
    test(`PROV-02 ${scheme}`, async ({ page }) => {
      await setTheme(page, scheme)
      const OUT = 'docs/screenshots'
      await signIn(page, 'admin', 600)
      await newWindowsTemplate(page, 'win11-build')
      await expect(page.getByTestId('create-params')).toBeVisible()
      await page.getByTestId('section-os').scrollIntoViewIfNeeded()
      await page.screenshot({ path: `${OUT}/prov02-new-template-${scheme}.png`, fullPage: true })
      await page.getByTestId('create-submit').click()
      await expect(page.getByTestId('template-build-banner')).toBeVisible()
      await expect(page.getByTestId('toast').filter({ hasText: 'Create win11-build: OK' })).toBeVisible({ timeout: 10_000 })
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/prov02-template-build-${scheme}.png`, clip: { x: 0, y: 0, width: 1920, height: 520 } })
      await template903(page)
      await page.goto('/guests/903')
      await expect(page.getByTestId('template-banner')).toBeVisible()
      await page.screenshot({ path: `${OUT}/prov02-template-banner-${scheme}.png`, clip: { x: 0, y: 0, width: 1920, height: 420 } })
      await page.goto('/guests/903?panel=convert-vm')
      await expect(page.getByTestId('convert-vm-call')).toBeVisible()
      await page.screenshot({ path: `${OUT}/prov02-convert-to-vm-${scheme}.png` })
      await template903(page, 'local-lvm')
      await page.goto('/guests/903?panel=convert-vm')
      await expect(page.getByTestId('convert-vm-refused')).toBeVisible()
      await page.screenshot({ path: `${OUT}/prov02-convert-refused-${scheme}.png` })
    })
  }
})
