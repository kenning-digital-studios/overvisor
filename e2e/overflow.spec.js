// SPDX-License-Identifier: AGPL-3.0-or-later
// No stray scrollbars: at 3 window widths x 3 browser zoom levels, nothing scrolls sideways and the
// only elements that scroll are the ones marked as scroll regions (data-scroll-region).
// Browser zoom Z in a W px window lays out exactly like a W/Z px CSS viewport at devicePixelRatio Z,
// which is how it is emulated here.
import { expect, headerAction, setTheme, test } from './helpers'

const WIDTHS = [1280, 1920, 2560]
const ZOOMS = [1, 1.25, 1.5]
const PAGES = ['/storage', '/backups', '/guests/218', '/guests/214', '/guests/290']

async function audit(page) {
  return page.evaluate(() => {
    const out = []
    const de = document.documentElement
    if (de.scrollWidth > de.clientWidth) out.push(`html scrollWidth ${de.scrollWidth} > ${de.clientWidth}`)
    if (document.body.scrollWidth > document.body.clientWidth) out.push(`body scrollWidth ${document.body.scrollWidth} > ${document.body.clientWidth}`)
    const main = document.querySelector('main')
    if (main.scrollWidth > main.clientWidth) out.push(`main scrollWidth ${main.scrollWidth} > ${main.clientWidth}`)
    for (const el of document.querySelectorAll('body *')) {
      const cs = getComputedStyle(el)
      const sx = /(auto|scroll)/.test(cs.overflowX) && el.scrollWidth > el.clientWidth + 1
      const sy = /(auto|scroll)/.test(cs.overflowY) && el.scrollHeight > el.clientHeight + 1
      if ((sx || sy) && !el.closest('[data-scroll-region]')) {
        out.push(`undesignated scrollbar on <${el.tagName.toLowerCase()} class="${String(el.className).slice(0, 60)}"> ${sx ? 'x' : ''}${sy ? 'y' : ''}`)
      }
    }
    return out
  })
}

for (const width of WIDTHS) {
  for (const zoom of ZOOMS) {
    test.describe(`${width}px @ ${zoom * 100}%`, () => {
      test.use({ viewport: { width: Math.round(width / zoom), height: Math.round(1080 / zoom) }, deviceScaleFactor: zoom })
      for (const path of PAGES) {
        test(`${path}`, async ({ page }) => {
          await page.goto(path)
          await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
          await page.waitForTimeout(150) // let ResponsiveContainer settle
          expect(await audit(page)).toEqual([])
        })
      }
      // SCR-02 Guests page: flat and grouped by node, in both themes, with the templates group open.
      for (const theme of ['dark', 'light']) {
        for (const layout of ['flat', 'node']) {
          test(`/guests ${layout} ${theme}`, async ({ page }) => {
            await setTheme(page, theme)
            await page.addInitScript((l) => localStorage.setItem('pm:guests:group:v1', JSON.stringify(l)), layout)
            await page.goto('/guests')
            await expect(page.getByTestId('guest-table')).toHaveAttribute('data-layout', layout)
            await page.getByTestId('templates-toggle').click()
            await page.waitForTimeout(100)
            expect(await audit(page)).toEqual([])
          })
        }
      }
      // SCR-03: the calm Needs attention state, both themes.
      for (const theme of ['dark', 'light']) {
        test(`/guests Nothing needs attention ${theme}`, async ({ page }) => {
          await setTheme(page, theme)
          await page.goto('/guests?f=attention')
          await expect(page.getByTestId('guests-calm')).toBeVisible()
          expect(await audit(page)).toEqual([])
        })
      }
      test('/guests/218 migrate dialog', async ({ page }) => {
        await page.goto('/guests/218')
        await (await headerAction(page, 'migrate')).click()  // UI-02: in More when the bar is narrow
        await page.getByRole('dialog').getByTestId('target-node4').click()
        expect(await audit(page)).toEqual([])
      })
    })
  }
}
