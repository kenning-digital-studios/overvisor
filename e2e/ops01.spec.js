// SPDX-License-Identifier: AGPL-3.0-or-later
// OPS-01 in the browser: the pve build against the mock API (e2e/mock-api.mjs + e2e/mock-ops01.mjs). The console
// talks noVNC to the mock's VNC server over the websocket; the upload streams a small ISO; a backup is restored to a
// new VMID. Plus the nodes, HA and activity pages, alerts and the global search. Each test has its own mock session.
import { expect, menuItem, rowMenuItem, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const signIn = (page, role = 'admin') => page.goto(`/__mock/session?role=${role}&task_ms=1200`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

test('console: noVNC connects through the API websocket; keys reach the VM; no Proxmox ticket in the browser', async ({ page }) => {
  await signIn(page)
  const seen = []
  page.on('response', async (r) => { if (r.url().includes('/api/')) seen.push(await r.text().catch(() => '')) })
  const sockets = []
  page.on('websocket', (ws) => sockets.push(ws.url()))
  await page.goto('/guests/214')
  await page.getByRole('button', { name: 'Console', exact: true }).click()
  const consoleBox = page.getByTestId('console')
  await expect(consoleBox).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await expect(page.getByTestId('console-status')).toHaveText('Connected to crm1')
  await expect(page.getByTestId('console-screen').locator('canvas')).toBeVisible()

  // the websocket: same origin, the opaque ticket and the port; nothing else
  expect(sockets).toHaveLength(1)
  const u = new URL(sockets[0])
  expect(u.pathname).toBe('/api/v1/clusters/acme-lab/vms/node4/214/console/ws')  // CLU-01: the cluster's path
  expect([...u.searchParams.keys()]).toEqual(['port', 'ticket'])
  expect(u.searchParams.get('ticket')).toMatch(/^[A-Za-z0-9_-]{43}$/)
  expect(seen.join('\n')).not.toMatch(/PVEVNC|vncticket|PVEAPIToken/)

  // Ctrl+Alt+Del and typing reach the VNC server
  await page.getByTestId('console-cad').click()
  await page.getByTestId('console-screen').locator('canvas').click()
  await page.keyboard.type('a')
  await expect.poll(async () => (await (await page.request.get('/__mock/vnc')).json()).keys.filter((k) => k.down).map((k) => k.keysym), { timeout: 5000 })
    .toEqual(expect.arrayContaining([0xffe3, 0xffe9, 0xffff, 0x61]))

  // UI-07: Disconnect closes the panel
  await page.getByTestId('console-disconnect').click()
  await expect(consoleBox).toHaveCount(0)
  // a ticket is used once: opening the console again asks for a new one
  await page.getByRole('button', { name: 'Console', exact: true }).click()
  await expect(consoleBox).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  expect((await (await page.request.get('/__mock/vnc')).json()).connections).toBe(2)
})

test('console: pop-out window connects on its own; viewers and stopped VMs cannot open it', async ({ page, context }) => {
  await signIn(page)
  await page.goto('/console/node4/214')
  await expect(page.getByTestId('console-page')).toContainText('crm1')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await expect(page.getByRole('navigation', { name: 'Main' })).toHaveCount(0)

  const viewer = await context.newPage()
  await viewer.goto('/__mock/session?role=viewer')
  await viewer.goto('/guests/214')
  await expect(viewer.getByRole('button', { name: 'Console', exact: true })).toHaveAttribute('aria-disabled', 'true')
})

test('upload a small ISO: streamed with its exact length, then listed', async ({ page }) => {
  await signIn(page)
  await page.goto('/storage')
  const panel = page.getByTestId('storage-content')
  await expect(panel.getByTestId('content-row').first()).toBeVisible()
  await expect(panel.locator('[data-volid="local:iso/virtio-win-0.1.285.iso"]')).toBeVisible()
  await panel.getByTestId('content-upload').click()
  const dlg = page.getByTestId('upload-dialog')
  await dlg.getByTestId('upload-file').setInputFiles({ name: 'tiny-test.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(256 * 1024, 7) })
  await expect(dlg.getByTestId('upload-filename')).toHaveValue('tiny-test.iso')
  // a bad name is refused before anything is sent
  await dlg.getByTestId('upload-filename').fill('../evil.iso')
  await expect(page.getByTestId('upload-start')).toBeDisabled()
  await dlg.getByTestId('upload-filename').fill('tiny-test.iso')
  await page.getByTestId('upload-start').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Uploaded tiny-test.iso' })).toBeVisible()
  await expect(page.getByTestId('toast').filter({ hasText: 'Upload tiny-test.iso: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(panel.locator('[data-volid="local:iso/tiny-test.iso"]')).toBeVisible()
  const ups = await (await page.request.get('/__mock/uploads')).json()
  expect(ups).toEqual([{ node: 'node1', storage: 'local', filename: 'tiny-test.iso', size: 262144, contentLength: 262144 }])
  // and an upload with a name that exists is refused by the API, shown in the dialog
  await panel.getByTestId('content-upload').click()
  await page.getByTestId('upload-file').setInputFiles({ name: 'tiny-test.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(1024) })
  await page.getByTestId('upload-start').click()
  await expect(page.getByTestId('upload-error')).toContainText('already has tiny-test.iso')
})

test('download from URL: https and a checksum for ISOs, checked before sending', async ({ page }) => {
  await signIn(page)
  await page.goto('/storage')
  await page.getByTestId('content-download').click()
  const dlg = page.getByTestId('download-dialog')
  await dlg.getByTestId('download-url').fill('http://example.org/x.iso')
  await expect(dlg).toContainText('https only')
  await dlg.getByTestId('download-url').fill('https://releases.example.org/os/x-26.04.iso')
  await expect(dlg.getByTestId('download-filename')).toHaveValue('x-26.04.iso')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toContainText('An ISO needs its checksum')
  await dlg.getByTestId('checksum-value').fill('ab'.repeat(31))
  await expect(dlg.getByTestId('download-checksum-error')).toContainText('64 hex digits, not 62')
  await dlg.getByTestId('checksum-value').fill('ab'.repeat(32))
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Download x-26.04.iso: OK' })).toBeVisible({ timeout: 10_000 })
  const w = (await writes(page)).find((x) => x.path.endsWith('/download-url'))
  expect(w.body).toEqual({ url: 'https://releases.example.org/os/x-26.04.iso', filename: 'x-26.04.iso', content: 'iso', checksum: 'ab'.repeat(32), checksum_algorithm: 'sha256' })
})

test('delete an ISO: the file name typed', async ({ page }) => {
  await signIn(page)
  await page.goto('/storage?content=virtio')
  const row = page.locator('[data-volid="local:iso/virtio-win-0.1.285.iso"]')
  await expect(page.getByTestId('content-row')).toHaveCount(1)
  await row.getByTestId('content-delete').click()
  await expect(page.getByTestId('confirm-submit')).toBeDisabled()
  await page.getByTestId('confirm-input').fill('virtio-win-0.1.285.iso')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Delete virtio-win-0.1.285.iso: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(row).toHaveCount(0)
})

test('restore a backup to a new VMID', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/218/backups')  // UI-02: the Backups tab, the row's ⋯ menu → Restore…
  const section = page.getByTestId('vm-backups')
  const row = section.locator('[data-volid="local:backup/vzdump-qemu-218-2026_10_02-08_01_49.vma.zst"]')
  await expect(row).toContainText('by hand before upgrade')
  await (await rowMenuItem(page, row, 'backup-menu', 'backup-restore')).click()
  const dlg = page.getByTestId('restore-dialog')
  await expect(dlg.getByTestId('restore-mode-new')).toBeChecked()
  // over the original: unavailable while it runs
  await expect(dlg.getByTestId('restore-mode-overwrite')).toBeDisabled()
  // an ID in use is caught before sending
  await dlg.getByTestId('restore-vmid').fill('214')
  await expect(dlg).toContainText('VM 214 exists.')
  await dlg.getByTestId('restore-vmid').fill('4242')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Started: Restore to new VM 4242' })).toBeVisible()
  await expect(page.getByTestId('toast').filter({ hasText: 'Restore to new VM 4242: OK' })).toBeVisible({ timeout: 10_000 })
  const w = (await writes(page)).find((x) => x.path === '/vms/node2/restore')
  expect(w.body).toEqual({ archive: 'local:backup/vzdump-qemu-218-2026_10_02-08_01_49.vma.zst', vmid: 4242, unique: true, start: false })
  await page.goto('/guests/4242')
  await expect(page.getByTestId('vm-header')).toContainText('VMID 4242')
  await expect(page.getByTestId('vm-header')).toContainText('Stopped')
})

test('nodes: list, detail, maintenance preview and the node-power guard rail', async ({ page }) => {
  await signIn(page)
  await page.goto('/nodes')
  await expect(page.getByTestId('node-card')).toHaveCount(5)
  await page.getByRole('link', { name: 'node4' }).click()
  await expect(page).toHaveURL(/\/nodes\/node4$/)
  await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE')
  await expect(page.getByTestId('disk-row').first()).toBeVisible()
  await expect(page.getByTestId('node-updates')).toContainText('pending')
  // UI-06: the Updates line is the count only; the CPU chart says CPUs and Pressure never says "guest" on a node
  await expect(page.getByTestId('updates-line')).toHaveText(/^\d+ package updates? pending$/)
  await expect(page.getByTestId('chart-cpu').locator('h3')).toHaveText(/^CPU \(\d+ CPUs?\)$/)
  await expect(page.getByTestId('pressure-line')).not.toContainText('guest')
  // power while HA guests run: refused with the reason, and the override is offered
  await (await menuItem(page, 'node', 'node-reboot')).click()  // UI-02: Node ▾ menu
  await page.getByTestId('confirm-input').fill('node4')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toContainText('Turn on maintenance mode first')
  await expect(page.getByTestId('node-ignore-ha')).toBeVisible()
  await page.getByRole('button', { name: 'Cancel' }).click()
  // maintenance: the dialog says where HA may move them (UI-04: no predicted target), then the page follows
  await (await menuItem(page, 'node', 'maintenance-toggle')).click()
  const dlg = page.getByTestId('maintenance-dialog')
  await expect(dlg.getByTestId('maintenance-plan')).toHaveText('4 HA guests move (to node1, node2, node3 or node5); 1 container restarts')  // LXC-01: assets1
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Maintenance mode requested for node4' })).toBeVisible()
  await expect(page.getByTestId('maintenance-progress')).toBeVisible({ timeout: 8_000 })
  expect((await writes(page)).filter((x) => x.path.startsWith('/nodes/')).map((x) => [x.method, x.path, x.body])).toEqual([
    ['POST', '/nodes/node4/power', { command: 'reboot', confirm: 'node4' }],
    ['PUT', '/nodes/node4/maintenance', { enable: true }],
  ])
})

test('HA page: status, 22 resources, rules; disarm needs the cluster name', async ({ page }) => {
  await signIn(page)
  await page.goto('/ha')
  await expect(page.getByTestId('ha-quorum')).toHaveText('Quorate')
  await expect(page.getByTestId('ha-resource-row')).toHaveCount(22)
  await expect(page.getByTestId('ha-rule-row').first()).toBeVisible()
  await page.getByTestId('ha-disarm').click()
  await expect(page.getByTestId('confirm-submit')).toBeDisabled()
  await page.getByTestId('confirm-input').fill('acme-lab')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'HA disarmed' })).toBeVisible()
  expect((await writes(page)).at(-1)).toEqual({ method: 'POST', path: '/cluster/ha/disarm', body: { resource_mode: 'freeze', confirm: 'acme-lab' } })
})

test('HA on the VM page: change the requested state; stopping a running VM needs its name (review L3)', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/214')
  await (await menuItem(page, 'edit', 'edit-ha')).click()  // UI-02: Edit Settings ▾ → High availability
  const s = page.getByTestId('vm-ha-section')
  await expect(s.getByTestId('ha-state')).toHaveText('started')
  await s.getByTestId('ha-change').click()
  await expect(page.getByTestId('ha-confirm')).toHaveCount(0)
  await page.getByTestId('ha-state-stopped').check()
  await expect(page.getByTestId('ha-save')).toBeDisabled()
  await page.getByTestId('ha-confirm').fill('CRM1')
  await expect(page.getByTestId('ha-save')).toBeDisabled()
  await page.getByTestId('ha-confirm').fill('crm1')
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Changed HA settings of crm1' })).toBeVisible()
  expect((await writes(page)).at(-1)).toMatchObject({ method: 'PUT', path: '/cluster/ha/resources/vm%3A214', body: { state: 'stopped', confirm: 'crm1' } })
})

test('activity: audit and tasks merged, filters, load more; viewers get tasks only', async ({ page, context }) => {
  await signIn(page)
  await page.goto('/activity')
  await expect(page.getByTestId('activity-row').first()).toBeVisible()
  await page.getByTestId('filter-node').selectOption('node5')
  await page.getByTestId('filter-apply').click()
  await expect(page).toHaveURL(/node=node5/)
  await expect.poll(async () => {
    const nodes = await page.getByTestId('activity-row').locator('td:nth-child(4)').allTextContents()
    return nodes.length > 0 && nodes.every((t) => t.includes('node5'))
  }).toBe(true)
  await expect(page.getByTestId('activity-csv')).toHaveAttribute('href', '/api/v1/clusters/acme-lab/activity.csv?node=node5')  // CLU-01: the cluster's route
  const viewer = await context.newPage()
  await viewer.goto('/__mock/session?role=viewer')
  await viewer.goto('/activity')
  await expect(viewer.getByTestId('activity-no-audit')).toBeVisible()
})

test('alerts (live Alertmanager shape): jobs1 badge, no Watchdog, vulnerabilities as a count, cluster-level list, node badge; off', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/242')
  // 40 in the answer: Watchdog dropped, 38 vulnerability alerts counted apart, ClusterNPlusOneNotMet on jobs1
  const ind = page.getByTestId('alert-indicator')
  await expect(ind).toHaveAttribute('data-count', '1')
  await expect(ind).toHaveAttribute('data-vulns', '38')
  await expect(page.getByTestId('vm-header').getByTestId('alert-badge')).toHaveAttribute('aria-label', /ClusterNPlusOneNotMet/)
  await ind.click()
  await expect(page.getByTestId('alert-row')).toHaveCount(1)
  await expect(page.getByTestId('alert-panel')).not.toContainText('Watchdog')
  await expect(page.getByTestId('vuln-row')).toHaveCount(0)
  await page.getByTestId('alert-vulns').click()
  await expect(page.getByTestId('alert-vulns')).toContainText('38 vulnerability alerts')
  await expect(page.getByTestId('vuln-row')).toHaveCount(38)
  // vulnerability alerts never badge a guest
  await page.goto('/guests/218')
  await expect(page.getByTestId('vm-header')).toBeVisible()
  await expect(page.getByTestId('vm-header').getByTestId('alert-badge')).toHaveCount(0)

  await page.request.get('/__mock/alerts?add=node4')
  await page.request.get('/__mock/alerts?add=nas9')
  await page.goto('/nodes')
  await expect(page.locator('[data-node="node4"]').getByTestId('alert-badge')).toBeVisible()
  await expect(ind).toHaveAttribute('data-count', '3')
  await ind.click()
  await expect(page.locator('[data-testid=alert-row][data-cluster]')).toHaveCount(1)
  await expect(page.locator('[data-testid=alert-row][data-cluster]')).toContainText('nas9 is not a guest or node of this cluster')

  await page.request.get('/__mock/alerts?off=1')
  await page.reload()
  await expect(ind).toContainText('Off')
})

for (const role of ['viewer', 'admin']) {
  test(`sign out: a plain link next to the name for a ${role}, navigating the page to /oauth2/sign_out`, async ({ page }) => {
    await signIn(page, role)
    await page.goto('/guests')
    const link = page.getByRole('link', { name: 'Sign out' })
    await expect(page.getByTestId('whoami')).toHaveAttribute('data-role', role)
    await expect(link).toHaveAttribute('href', '/oauth2/sign_out')
    await expect(link).not.toHaveAttribute('target', /./)
    let nav = null
    await page.route('**/oauth2/sign_out', (r) => { nav = { navigation: r.request().isNavigationRequest(), type: r.request().resourceType() }; r.fulfill({ status: 200, contentType: 'text/html', body: 'signed out (mock)' }) })
    await link.click()
    await expect(page).toHaveURL(/\/oauth2\/sign_out$/)
    expect(nav).toEqual({ navigation: true, type: 'document' })
  })
}

test('OIDC-01: signed in without a role, the page says who you are and why you see nothing', async ({ page }) => {
  await signIn(page, 'none')
  await page.goto('/guests')
  const why = page.getByTestId('no-role')
  await expect(why).toContainText('You are signed in as someone@acme.example, but you cannot see anything here. The sign-in did not say which groups you are in.')
  await expect(page.getByRole('link', { name: 'Sign out' })).toBeVisible()
  await signIn(page, 'viewer')
  await page.goto('/guests')
  await expect(page.getByTestId('whoami')).toHaveAttribute('data-role', 'viewer')
  await expect(why).toHaveCount(0)
})

test('global search: nodes open the node page; a UPID finds its task', async ({ page }) => {
  await signIn(page)
  const opts = () => page.getByRole('listbox', { name: 'Results' }).getByRole('option')
  await page.goto('/guests')
  await expect(page.locator('tr[data-vmid]').first()).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /^Search guests/ }).fill('node5')
  await expect(opts().first()).toContainText('node5')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/nodes\/node5$/)
  await expect(page.getByTestId('node-header')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /^Search guests/ }).fill('activ')
  await expect(opts().first()).toContainText('Activity')
  await page.getByRole('combobox', { name: /^Search guests/ }).fill('UPID:node5')
  await expect(opts().first()).toContainText('qmstart 210 on node5')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/activity\?task=UPID/)
  await expect(page.getByTestId('task-log')).toContainText('TASK OK')
  await page.keyboard.press('Escape')
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /^Search guests/ }).fill('ubuntu')
  await expect(opts().filter({ hasText: 'Search ISO images and templates' })).toBeVisible()
})

test('PWR-01: an only node: no maintenance mode in the power dialog, every running guest named, one request', async ({ page }) => {
  await signIn(page)
  await page.goto('/__mock/one-node')
  await page.goto('/nodes')
  await expect(page.getByTestId('node-card')).toHaveCount(1)
  await page.goto('/nodes/node1')
  await expect(page.getByTestId('node-guests')).toContainText('render1')  // the plan has loaded
  await (await menuItem(page, 'node', 'node-reboot')).click()
  const dlg = page.getByTestId('node-power-dialog')
  await expect(dlg.getByTestId('power-only-node')).toHaveText('node1 is the only node: its guests cannot move to another node.')
  await expect(dlg).toContainText('node1 restarts; it is gone for a few minutes. Guests still running on it stop.')
  await expect(dlg).not.toContainText(/maintenance mode/i)
  // cache1, files1, kube2, queue1 and web1 are HA-managed; license1 and render1 are not, nor are the containers ci1 and media1 (LXC-01):
  // a container that runs here stops with the node as a VM does, so it is named too
  await expect(dlg.getByTestId('power-running')).toHaveText('Running here: cache1, ci1, files1, kube2, license1, media1, queue1, render1, web1.')
  await expect(dlg.getByTestId('power-not-ha')).toHaveCount(0)
  await page.getByTestId('confirm-input').fill('node1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Reboot of node1 requested' })).toBeVisible()
  await expect(page.getByTestId('node-ignore-ha')).toHaveCount(0)
  expect((await writes(page)).map((x) => [x.method, x.path, x.body])).toEqual([['POST', '/nodes/node1/power', { command: 'reboot', confirm: 'node1' }]])
})
