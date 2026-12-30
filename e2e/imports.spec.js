// SPDX-License-Identifier: AGPL-3.0-or-later
// The Import tab in the browser: the pve build against the mock API (e2e/mock-imp01.mjs). Each test has its own mock session.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

async function open(page, { role = 'admin', hook = '' } = {}) {
  await page.request.get(`/__mock/session?role=${role}&task_ms=600`)
  if (hook) await page.request.get(`/__mock/imp01?${hook}`)
  await page.goto('/storage')
  await page.getByTestId('content-kind-import').click()
}
const row = (page, name) => page.getByTestId('content-row').filter({ hasText: name })
const details = async (page, name) => {
  await row(page, name).getByTestId('import-open').click()
  return page.getByTestId('import-details')
}
const axe = async (page, sel) => (await new AxeBuilder({ page }).include(sel).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].html}`)

test('the tab lists what can be imported, and Details shows an OVA', async ({ page }) => {
  await open(page)
  await expect(page.getByTestId('content-row')).toHaveCount(5)
  await expect(row(page, 'app-web1.ova')).toContainText('OVA')
  await expect(row(page, 'billing.vmdk')).toContainText('Disk image')
  const d = await details(page, 'files2-win.ova')
  await expect(d.locator('[data-fact]')).toHaveText(['OVA', 'files2', 'Windows 11 / Server 2022 / 2025', '4 cores', '8 GiB', 'UEFI', '18.4 GiB'])
  await expect(d.getByTestId('import-disks').locator('tbody tr')).toHaveText([/scsi0files2 system\.vmdk80\.0 GiB/, /scsi1files2 data\.vmdk200\.0 GiB/])
  await expect(d.getByTestId('import-nets').locator('tbody tr')).toHaveCount(2)
  await expect(d.locator('[data-code=efi_state_lost]')).toContainText('WarningThe EFI settings are not in the file')
  await page.keyboard.press('Escape')
  await expect(d).toBeHidden()
  await expect(row(page, 'files2-win.ova').getByTestId('import-open')).toBeFocused()
})

test('a disk image has its format and size only; a file that can not be read says so', async ({ page }) => {
  await open(page)
  const d = await details(page, 'db-old.raw')
  await expect(d.locator('[data-fact]')).toHaveText(['Disk image', 'raw', '40.0 GiB'])
  await expect(d.getByTestId('import-problems-none')).toBeVisible()
  await expect(d.getByRole('table')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await details(page, 'broken.ova')
  await expect(d.locator('[data-code=not_readable]')).toHaveAttribute('data-level', 'stop')
  await expect(d.locator('[data-code=not_readable]')).toContainText('Export the VM again')
})

test('no working storage, an ESXi VM that runs, a file that is gone', async ({ page }) => {
  await open(page, { hook: 'working=none&esxi=1' })
  const d = await details(page, 'app-web1.ova')
  await expect(d.locator('[data-code=no_working_storage]')).toContainText('Allow the content "Disk image"')
  await page.keyboard.press('Escape')
  await page.route('**/storage/local/import?*', (r) => r.fulfill({ status: 404, json: { error: 'not_found', detail: 'local has no such file now' } }))
  await details(page, 'app-web1.ova')
  await expect(d.getByTestId('import-error')).toHaveText('local has no such file now')
  await page.keyboard.press('Escape')
  await page.getByTestId('content-storage').selectOption('esxi-lab')
  await expect(page.getByRole('tab')).toHaveText(['Import'])
  await expect(row(page, 'crm-old')).toContainText('ESXi VM')
  // nothing is uploaded to an ESXi host or deleted there
  await expect(page.getByTestId('content-upload').or(page.getByTestId('content-download')).or(page.getByTestId('content-delete'))).toHaveCount(0)
  await details(page, 'crm-old')
  await expect(d.locator('[data-code=guest_running]')).toContainText('Shut it down on ESXi first')
})

test('text from the file is only text, and cut', async ({ page }) => {
  await open(page, { hook: 'odd=1' })
  const d = await details(page, 'odd.ova')
  await expect(d.locator('[data-fact=Name]')).toHaveText('<img src=x onerror=alert(1)>')
  await expect(d.locator('img')).toHaveCount(0)
  await expect(d.locator('[data-code=new_code]')).toHaveAttribute('data-level', 'stop')
  await expect(d.locator('[data-code=new_code]')).toContainText('<b>Something new</b>')
  expect((await d.locator('[data-code=other]').innerText()).length).toBeLessThan(430)
  expect(await d.getByTestId('import-disks').innerText()).not.toContain('\u202e')
})

test('a viewer sees the tab and the details, and no button that changes anything', async ({ page }) => {
  await open(page, { role: 'viewer' })
  await expect(row(page, 'app-web1.ova')).toBeVisible()
  await expect(page.getByTestId('content-table').getByRole('button', { name: /^(?!Details of )/ })).toHaveCount(0)
  await expect(page.getByTestId('content-gate')).toContainText('You can look, not change')
  await expect(page.getByTestId('content-upload').or(page.getByTestId('content-download'))).toHaveCount(0)
  await expect((await details(page, 'app-web1.ova')).locator('[data-fact=Name]')).toHaveText('app-web1')
})

const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const T = (page, id) => page.getByTestId(id)
async function openImport(page, name, opts) {
  await open(page, opts)
  await row(page, name).getByTestId('import-start').click()
  return T(page, 'import-dialog')
}
const ready = (page) => expect(T(page, 'import-submit')).not.toHaveAttribute('aria-disabled', 'true')

test('import a Linux OVA: filled from the file, planned, followed in Tasks; no path is sent', async ({ page }) => {
  const dlg = await openImport(page, 'app-web1.ova')
  await expect(dlg.getByTestId('imp-name')).toHaveValue('app-web1')
  await expect(dlg.getByTestId('imp-ostype')).toHaveValue('l26')
  await expect(dlg.getByTestId('imp-controller')).toHaveValue('virtio-scsi')
  await expect(dlg.getByTestId('imp-model-net0')).toHaveValue('virtio')
  await expect(dlg.getByTestId('imp-working')).toHaveValue('files-smb')
  await expect(dlg.getByTestId('imp-drivers')).toHaveCount(0)
  await dlg.getByTestId('imp-vlan-net0').fill('30')
  await dlg.getByTestId('imp-mac-net0').check()
  await dlg.getByTestId('imp-tags').fill('prod web')
  await dlg.getByTestId('imp-vmid').fill('905')
  await dlg.getByTestId('imp-target').selectOption('local-lvm')
  await expect(T(page, 'import-plan')).toContainText('VM 905 on node1: 20.0 GiB, and 20.0 GiB on files-smb while it unpacks')
  await ready(page)
  await T(page, 'import-submit').click()
  await expect(dlg).toHaveCount(0)
  await expect(T(page, 'toast').filter({ hasText: 'Import app-web1: OK' })).toBeVisible({ timeout: 10_000 })
  const sent = (await writes(page)).filter((w) => w.path === '/imports')
  expect(sent).toHaveLength(1)
  expect(sent[0].body).toEqual({
    node: 'node1', storage: 'local', volume: 'local:import/app-web1.ova', seen: expect.stringMatching(/^[0-9a-f]{64}$/), name: 'app-web1', vmid: 905, ostype: 'l26', cores: 2, sockets: 1, memory: 4096,
    bios: 'seabios', controller: 'virtio-scsi', target: 'local-lvm', working: 'files-smb', disks: [{ key: 'scsi0', storage: null, take: true }],
    nets: [{ key: 'net0', bridge: 'vmbr0', vlan: 30, model: 'virtio', keep_mac: true }], pool: null, tags: ['prod', 'web'], agent: false,
  })
})

test('Windows: SATA and E1000E with the reason; a disk is left out, another storage for one, cards changed', async ({ page }) => {
  const dlg = await openImport(page, 'files2-win.ova')
  await expect(dlg.getByTestId('imp-controller')).toHaveValue('sata')
  await expect(dlg.getByTestId('imp-model-net1')).toHaveValue('e1000e')
  await expect(dlg.getByTestId('imp-drivers')).toHaveText('SATA and E1000E: Windows starts without extra drivers.')
  await expect(dlg.getByTestId('imp-bios')).toHaveValue('ovmf')
  // the defaults follow the OS type until they are changed by hand
  await dlg.getByTestId('imp-ostype').selectOption('l26')
  await expect(dlg.getByTestId('imp-controller')).toHaveValue('virtio-scsi')
  await dlg.getByTestId('imp-ostype').selectOption('win11')
  await dlg.getByTestId('imp-remove-net0').click()
  await dlg.getByTestId('imp-net-add').click()
  await expect(dlg.locator('[data-net]')).toHaveCount(2)
  await dlg.getByTestId('imp-take-scsi0').uncheck()
  await dlg.getByTestId('imp-take-scsi1').uncheck()
  await expect(T(page, 'import-submit-reason')).toContainText('Disks: take at least one')
  await dlg.getByTestId('imp-take-scsi1').check()
  await dlg.getByTestId('imp-storage-scsi1').selectOption('scratch')
  await expect(T(page, 'import-plan')).toContainText('200.0 GiB')
  await ready(page)
  await T(page, 'import-submit').click()
  await expect(dlg).toHaveCount(0)
  const { body } = (await writes(page)).find((w) => w.path === '/imports')
  expect(body.disks).toEqual([{ key: 'scsi0', storage: null, take: false }, { key: 'scsi1', storage: 'scratch', take: true }])
  expect(body.nets.map((n) => [n.key, n.model, n.keep_mac])).toEqual([['net1', 'e1000e', false], ['net2', 'e1000e', false]])
})

test('a disk image: nothing is filled in, and what is missing is named', async ({ page }) => {
  const dlg = await openImport(page, 'billing.vmdk')
  for (const id of ['imp-name', 'imp-cores', 'imp-memory', 'imp-ostype']) await expect(dlg.getByTestId(id)).toHaveValue('')
  await expect(dlg.getByTestId('imp-working')).toHaveCount(0)
  await expect(T(page, 'import-submit')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'import-submit').click({ force: true })
  await expect(dlg.getByTestId('imp-name')).toBeFocused()
  await dlg.getByTestId('imp-name').fill('billing')
  await dlg.getByTestId('imp-ostype').selectOption('l26')
  await dlg.getByTestId('imp-cores').fill('2')
  await dlg.getByTestId('imp-memory').fill('2048')
  await ready(page)
  await T(page, 'import-submit').click()
  await expect(dlg).toHaveCount(0)
  expect((await writes(page)).find((w) => w.path === '/imports').body).toMatchObject({ working: null, disks: [{ key: 'disk0', take: true }] })
})

test('Import is disabled with its reason while something stops it, and Check again sees that it is solved', async ({ page }) => {
  const dlg = await openImport(page, 'app-web1.ova', { hook: 'working=none' })
  await expect(dlg.locator('[data-code=no_working_storage]')).toContainText('Allow the content')
  await expect(T(page, 'import-submit')).toHaveAttribute('aria-disabled', 'true')
  await expect(T(page, 'import-submit-reason')).toContainText('No storage on this node can unpack the file')
  await dlg.getByTestId('imp-name').press('Enter')
  await page.request.get('/__mock/imp01?working=two')
  await dlg.getByTestId('import-again').click()
  await expect(T(page, 'import-submit-reason')).toContainText('Working storage: choose one')
  await dlg.getByTestId('imp-working').selectOption('imp-work')
  await ready(page)
  await page.request.get('/__mock/imp01?full=1')
  await T(page, 'import-submit').click()
  await expect(dlg.locator('[data-code=no_space]')).toContainText('10.0 GiB free, and 20.0 GiB are needed')
  await page.request.get('/__mock/imp01?full=0')
  await dlg.getByTestId('import-again').click()
  await ready(page)
  expect((await writes(page)).filter((w) => w.path === '/imports')).toHaveLength(1)
})

test('a file that changes under the dialog fills it again, and nothing is imported by that click', async ({ page }) => {
  const dlg = await openImport(page, 'app-web1.ova')
  await ready(page)
  await page.request.get('/__mock/imp01?change=app-web1.ova')
  await T(page, 'import-submit').click()
  await expect(dlg.getByTestId('import-changed')).toBeVisible()
  await expect(dlg.getByTestId('imp-cores')).toHaveValue('7')
  await ready(page)
  expect(await page.request.get('/api/v1/clusters/acme-lab/tasks').then((r) => r.json()).then((b) => b.data.filter((t) => t.type === 'qmcreate'))).toEqual([])
})

test('an import whose answer is lost is not sent a second time', async ({ page }) => {
  const dlg = await openImport(page, 'app-web1.ova', { hook: 'lost=1' })
  await ready(page)
  await T(page, 'import-submit').click()
  await expect(dlg.getByTestId('import-unsure')).toContainText('It is not known whether the import started')
  await expect(T(page, 'import-submit')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'import-submit').click({ force: true })
  expect((await writes(page)).filter((w) => w.path === '/imports')).toHaveLength(1)
})

test('upload, download from a URL and delete a file to import', async ({ page }) => {
  await open(page)
  await T(page, 'content-upload').click()
  await expect(T(page, 'upload-limit')).toContainText("Up to 16 GiB; node1 needs twice the file's size free")
  await T(page, 'upload-file').setInputFiles({ name: 'small vm.ova', mimeType: 'application/octet-stream', buffer: Buffer.alloc(4096) })
  await expect(T(page, 'upload-start')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'upload-filename').fill('small-vm.ova')
  await T(page, 'upload-start').click()
  await expect(row(page, 'small-vm.ova')).toBeVisible({ timeout: 10_000 })
  await T(page, 'content-download').click()
  await T(page, 'download-url').fill('https://files.example.org/a+b.qcow2')
  await expect(T(page, 'download-dialog')).toContainText('at most 64 letters')
  await T(page, 'download-filename').fill('ab.qcow2')
  await T(page, 'confirm-submit').click()
  await expect(T(page, 'confirm-error')).toContainText('A download needs its checksum')
  await T(page, 'checksum-value').fill('ab'.repeat(32))
  await T(page, 'confirm-submit').click()
  await expect(row(page, 'ab.qcow2')).toBeVisible({ timeout: 10_000 })
  await row(page, 'small-vm.ova').getByTestId('content-delete').click()
  await expect(T(page, 'confirm-submit')).toBeDisabled()
  await T(page, 'confirm-input').fill('small-vm.ova')
  await T(page, 'confirm-submit').click()
  await expect(row(page, 'small-vm.ova')).toHaveCount(0, { timeout: 10_000 })
  const sent = await writes(page)
  expect(sent.find((w) => w.path.endsWith('/upload')).body).toEqual({ content: 'import', filename: 'small-vm.ova' })
  expect(sent.find((w) => w.path.endsWith('/download-url')).body).toEqual({ url: 'https://files.example.org/a+b.qcow2', filename: 'ab.qcow2', content: 'import', checksum: 'ab'.repeat(32), checksum_algorithm: 'sha256' })
})

for (const theme of ['light', 'dark']) {
  test(`phone width and accessibility, ${theme}`, async ({ page }) => {
    await setTheme(page, theme)
    await page.setViewportSize({ width: 390, height: 844 })
    await open(page)
    await expect(row(page, 'files2-win.ova')).toContainText('OVA · 18.4 GiB')
    const fits = (sel) => page.locator(sel).evaluate((e) => e.scrollWidth <= e.clientWidth)
    expect(await fits('[data-testid=storage-content] [data-scroll-region=x]')).toBe(true)
    expect(await axe(page, '[data-testid=storage-content]')).toEqual([])
    const d = await details(page, 'files2-win.ova')
    await expect(d.getByTestId('import-disks')).toBeVisible()
    expect(await fits('[data-testid=import-details] [data-panel-body]')).toBe(true)
    expect(await axe(page, '[data-testid=import-details]')).toEqual([])
    await page.keyboard.press('Escape')
    await row(page, 'files2-win.ova').getByTestId('import-start').click()
    await ready(page)
    expect(await fits('dialog[open] [data-scroll-region=y]')).toBe(true)
    expect(await axe(page, 'dialog[open]')).toEqual([])
  })
}

// ---- an ESXi host ----

async function openHost(page, opts = {}) {
  await open(page, { ...opts, hook: `esxi=1${opts.hook ? `&${opts.hook}` : ''}` })
  await page.getByTestId('content-storage').selectOption('esxi-lab')
}
const tick = async (page, ...names) => { for (const n of names) await row(page, n).getByTestId('import-tick').check() }

test('one VM of an ESXi host is imported as a file is, without a working storage', async ({ page }) => {
  await openHost(page)
  await expect(T(page, 'esxi-host')).toHaveText('ESXi host 10.20.0.60AnswersCertificate not checked')
  await row(page, 'shop web').getByTestId('import-start').click()
  const dlg = T(page, 'import-dialog')
  await expect(dlg.getByTestId('imp-name')).toHaveValue('shop-web')
  await expect(dlg.getByTestId('imp-sockets')).toHaveValue('2')
  await expect(dlg.getByTestId('imp-working')).toHaveCount(0)
  await dlg.getByTestId('imp-node').selectOption('node3')
  await ready(page)
  await T(page, 'import-submit').click()
  await expect(dlg).toHaveCount(0)
  expect((await writes(page)).find((w) => w.path === '/imports').body).toMatchObject({ node: 'node3', storage: 'esxi-lab', volume: 'esxi-lab:dc1/store1/shop web/shop web.vmx', working: null })
})

test('a VM that runs is refused; a disk of unknown size is told once', async ({ page }) => {
  await openHost(page)
  await row(page, 'crm-old').getByTestId('import-start').click()
  await expect(T(page, 'import-submit-reason')).toContainText('The VM runs on ESXi')
  await page.keyboard.press('Escape')
  await row(page, 'print1').getByTestId('import-start').click()
  await ready(page)
  await expect(T(page, 'import-problems').locator('li')).toHaveCount(1)
  await expect(T(page, 'import-problems')).toContainText('The size of scsi0 is not known')
})

test('several VMs: one is left out with its reason, a name is changed, one job, and Stop skips the rest', async ({ page }) => {
  await openHost(page)
  await expect(T(page, 'import-many-open')).toHaveAttribute('aria-disabled', 'true')
  await tick(page, 'crm-old', 'shop web', 'ledger', 'print1')
  await page.request.get('/__mock/session?role=admin&task_ms=4000')
  await page.request.get('/__mock/imp01?esxi=1')
  await T(page, 'import-many-open').click()
  const dlg = T(page, 'import-many')
  const vm = (name) => dlg.locator(`[data-testid=many-row][data-volid*="${name}"]`)
  await expect(vm('crm-old')).toContainText('Left outThe VM runs on ESXi')
  await expect(vm('crm-old').locator('input')).toHaveCount(0)
  await expect(vm('ledger')).toContainText('160.0 GiB')
  await expect(vm('ledger')).toContainText('Ready')
  await expect(vm('print1')).toContainText('Not known')
  await expect(T(page, 'import-many-submit')).toHaveText('Import 3 VMs')
  await vm('ledger').getByTestId('many-name').fill('shop-web')
  await expect(vm('ledger')).toContainText('already exists')
  await T(page, 'import-many-submit').click({ force: true })
  await expect(vm('ledger').getByTestId('many-name')).toBeFocused()
  await vm('ledger').getByTestId('many-name').fill('ledger2')
  await vm('ledger').getByTestId('many-vmid').fill('950')
  await dlg.getByTestId('many-vlan').fill('30')
  await expect(T(page, 'many-sum')).toContainText('3 VMs on node1: 184.0 GiB and disks of unknown size')
  await T(page, 'import-many-submit').click()
  await expect(dlg).toHaveCount(0)
  await expect(page.getByTestId('import-tick').locator(':checked')).toHaveCount(0)
  await T(page, 'task-tray').click()
  await T(page, 'job-row').getByTestId('job-stop').click()
  await T(page, 'job-row').getByRole('link').click()
  await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'failed', { timeout: 15_000 })
  await expect(T(page, 'job-chain')).toHaveCount(3)
  expect(await T(page, 'job-chain').evaluateAll((l) => l.map((e) => e.dataset.status))).toEqual(['ok', 'skipped', 'skipped'])
  await expect(T(page, 'job-chain').nth(1)).toContainText('stopped by')
  await expect(T(page, 'job-stop')).toHaveCount(0)
  const sent = await writes(page)
  const { items } = sent.find((w) => w.path === '/imports/batch').body
  expect(items.map((x) => [x.name, x.vmid, x.controller, x.nets.map((n) => [n.model, n.vlan])])).toEqual([
    ['shop-web', null, 'virtio-scsi', [['virtio', 30]]], ['ledger2', 950, 'sata', [['e1000e', 30], ['e1000e', 30]]], ['print1', null, 'virtio-scsi', [['virtio', 30]]]])
  expect(sent.filter((w) => w.path.endsWith('/stop'))).toHaveLength(1)
})

test('a refusal names the VM in its row, and nothing is sent again after a lost answer', async ({ page }) => {
  await openHost(page)
  await tick(page, 'shop web', 'ledger')
  await T(page, 'import-many-open').click()
  const rows = T(page, 'many-row')
  const submit = T(page, 'import-many-submit')
  let answer = { status: 409, json: { error: 'vmid_taken', detail: 'VM ID 950 is in use', index: 1 } }
  let n = 0
  await page.route('**/imports/batch', (r) => { n += 1; return r.fulfill(answer) })
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  await submit.click()
  await expect(rows.nth(1)).toContainText('RefusedVM ID 950 is in use')
  await expect(rows.nth(0)).toContainText('Warning')
  await expect(submit).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'many-again').click()
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  answer = { status: 504, json: { error: 'write_uncertain', detail: 'node1 did not answer in time' } }
  await submit.click()
  await expect(T(page, 'many-unsure')).toContainText('It is not known whether the import started')
  await submit.click({ force: true })
  expect(n).toBe(2)
})

test('a host that does not answer says so; a viewer gets no tick boxes', async ({ page }) => {
  await openHost(page, { role: 'viewer' })
  await expect(T(page, 'esxi-state')).toHaveText('Answers')
  await expect(page.getByTestId('storage-content').getByRole('checkbox')).toHaveCount(0)
  await expect(T(page, 'import-many-open').or(T(page, 'import-start'))).toHaveCount(0)
  await openHost(page, { hook: 'esxi_off=1' })
  await expect(T(page, 'esxi-state')).toHaveText('Does not answer')
  await expect(page.getByTestId('storage-content').getByRole('alert')).toContainText('esxi-lab did not answer')
})

test('New → Import VM opens the Import tab where there is something to import, and the address keeps it', async ({ page }) => {
  const start = async (hook) => {
    await page.request.get('/__mock/session?role=admin')
    await page.request.get(`/__mock/imp01?${hook}`)
    await page.goto('/guests')
    await T(page, 'new-menu').click()
    await T(page, 'new-import').click()
  }
  const chosen = async (storage) => {
    await expect(page.getByTestId('content-kind-import')).toHaveAttribute('aria-selected', 'true')
    await expect(T(page, 'content-storage')).toHaveValue(storage)
  }
  await start('esxi=1&empty=1')
  await expect(page).toHaveURL(/\/storage\?tab=import#storage-content$/)
  await chosen('esxi-lab')
  await expect(page.getByRole('heading', { name: 'Content' })).toBeInViewport()
  await page.reload()
  await chosen('esxi-lab')
  // a choice of the person stays, and another tab is in the address too
  await T(page, 'content-storage').selectOption('local')
  await chosen('local')
  await page.getByTestId('content-kind-iso').click()
  await expect(page).toHaveURL(/\/storage\?tab=iso$/)
  await page.reload()
  await expect(page.getByTestId('content-kind-iso')).toHaveAttribute('aria-selected', 'true')
  // from the page itself
  await T(page, 'new-menu').click()
  await T(page, 'new-import').click()
  await chosen('esxi-lab')
  // nothing anywhere: the first storage that takes imports
  await start('esxi=0&empty=1')
  await chosen('local')
  await expect(page.getByTestId('content-table')).toContainText('Empty.')
})

for (const theme of ['light', 'dark']) {
  test(`the ESXi list and the dialog for several: phone width and accessibility, ${theme}`, async ({ page }) => {
    await setTheme(page, theme)
    await page.setViewportSize({ width: 390, height: 844 })
    await openHost(page)
    await T(page, 'import-tick-all').check()
    const fits = (sel) => page.locator(sel).evaluate((e) => e.scrollWidth <= e.clientWidth)
    expect(await fits('[data-testid=storage-content] [data-scroll-region=x]')).toBe(true)
    expect(await axe(page, '[data-testid=storage-content]')).toEqual([])
    await T(page, 'import-many-open').click()
    await expect(T(page, 'import-many-submit')).not.toHaveAttribute('aria-disabled', 'true')
    expect(await fits('dialog[open] [data-scroll-region=y]')).toBe(true)
    expect(await axe(page, 'dialog[open]')).toEqual([])
  })
}
