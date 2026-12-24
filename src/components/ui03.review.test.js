// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-03: regression tests for its review.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { reportLiveStatus, resetLiveStatus } from '../data/liveStatus'
import LiveLabel from './LiveLabel'
import Menu from './Menu'

afterEach(() => { cleanup(); act(() => resetLiveStatus()) })

describe('Menu split button (the VM header Power button)', () => {
  // Mutation check: removing the `if (!split.reason)` guard in Menu.jsx left all 337 vitest and the e2e suites green.
  it('a split button disabled for a reason never runs its action, and says why inline', () => {
    const onClick = vi.fn()
    render(h(Menu, { label: 'Power', entries: [{ id: 'stop', label: 'Stop', onSelect: () => {} }], testid: 'm',
      split: { label: 'Start', action: 'start', reason: 'It is already running', onClick, testid: 'power-main' } }))
    const b = screen.getByTestId('power-main')
    expect(b.getAttribute('aria-disabled')).toBe('true')
    const described = b.getAttribute('aria-describedby').split(' ').map((id) => document.getElementById(id))
    // the reason is a real element (not the tooltip's sr-only copy)
    expect(described.some((el) => el && !el.closest('.sr-only') && el.textContent === 'It is already running')).toBe(true)
    fireEvent.click(b)
    b.focus()
    fireEvent.keyDown(b, { key: 'Enter' })
    fireEvent.click(b)
    expect(onClick).not.toHaveBeenCalled()
  })
  it('enabled, the same button runs its action', () => {
    const onClick = vi.fn()
    render(h(Menu, { label: 'Power', entries: [{ id: 'stop', label: 'Stop', onSelect: () => {} }], testid: 'm',
      split: { label: 'Start', action: 'start', reason: null, onClick, testid: 'power-main' } }))
    fireEvent.click(screen.getByTestId('power-main'))
    expect(onClick).toHaveBeenCalledTimes(1)
  })
})

// Regression F1 (was FINDING F1, fixed): the header's live-status pill says "Not authorised" / "Error" / "Stale", and the reason and
// what to do ("Proxmox refused the read-only token. The token may be wrong or revoked.", the error message) live only
// in its hover/focus tooltip. That is a state whose reason is hover-only, which the order rules out app-wide.
describe('regression F1: the live status says why without hover', () => {
  for (const [state, message, text] of [
    ['unauthorized', 'Proxmox refused the token: 401 permission denied', 'Proxmox refused the token: 401 permission denied'],
    ['error', 'Cannot reach overvisor-api', 'Cannot reach overvisor-api'],
  ]) {
    it(`${state}: "${text}" is in the page without hovering`, () => {
      act(() => reportLiveStatus({ state, message, fetchedAt: null }))
      render(h(LiveLabel))
      expect(screen.getByTestId('live-status').textContent).not.toBe('') // rendered
      expect(screen.queryByRole('tooltip')).toBeNull() // nothing hovered
      // visible text only: the tooltip keeps an sr-only copy of its content in the DOM, which is not "shown"
      const shown = [...document.body.querySelectorAll('*')].filter((el) => !el.closest('.sr-only, [role=tooltip]') && [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.includes(text)))
      expect(shown.length).toBeGreaterThan(0)
    })
  }
})
