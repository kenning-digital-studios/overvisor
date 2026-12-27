// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01: the acknowledgement of a change that lets HA move a container (section 5 of the order, second note, point 2): the sentence,
// and `restart: true` in the request only when it was on screen. The API refuses a running container without it (409 restart_required),
// also one the page did not know of; then the sentence appears with the names, nothing has been changed, and the same button accepts it.
import { useState } from 'react'
import { restartsText } from '../../lib/ctActions'
import ConfirmDialog, { ConfirmForm } from '../ConfirmDialog'

/**
 * @param {boolean} known the page has already named the containers that restart (the API's check of a move). For every other change only
 *   the API knows whether HA moves one, and which: it is sent without the acknowledgement, and the API asks
 * @param {string} [of] what is asked for (the target, the form's values): an acknowledgement is for that only, and a changed form asks again
 * @param {Array<{ sid: string, name?: string }>|null} [first] the containers that the API has named already, in answer to the same request
 */
export function useHaRestart(known, of = '', first = null) {
  const [asked, setAsked] = useState(/** @type {{ of: string, containers: Array<{ sid: string, name?: string }> }|null} */ (first && { of, containers: first }))
  const named = asked?.of === of ? asked.containers : null
  const shown = known || named !== null
  return {
    shown,
    /** The containers that the API named. */
    named: named ?? [],
    /** Is this error still true? "Do it again to accept that" is, only for what was asked about: not for another target or a changed form. */
    holds: (error) => !!error && (error.code !== 'restart_required' || named !== null),
    /** The part of the request's body. */
    body: shown ? { restart: true } : {},
    /** Send it; a refusal for want of the acknowledgement brings the sentence up, and says what to do. @param {() => Promise<any>} send */
    guard: async (send) => {
      try {
        return await send()
      } catch (e) {
        if (e?.code !== 'restart_required') throw e
        const containers = e.body?.containers ?? []
        setAsked({ of, containers })
        const who = containers.map((c) => `${c.name ? `${c.name} ` : ''}(CT ${c.sid.split(':')[1]})`).join(', ')
        throw Object.assign(new Error(`${who || 'A running container'} may restart. Nothing was changed yet: do it again to accept that.`), { code: e.code })
      }
    },
  }
}

/** @param {{ names?: Array<{ sid: string, name?: string }>, may?: boolean, children?: React.ReactNode }} props `names`: the containers that restart, as the API named them; `may`: this is not a move that was asked for */
export function HaRestartNote({ names = [], may = false, children = null }) {
  return <p className="rounded-lg bg-amber-50 p-2 text-sm text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30" data-testid="ha-restart-note">{restartsText(names, { may })}{children ? <> {children}</> : null}</p>
}

/**
 * A confirmation of a change that may restart a container: `onConfirm` gets the acknowledgement for the body. `says`: a container is concerned, so the
 * sentence is there from the start, without an acknowledgement. `named`: the API has refused this very change already and named them, so confirming
 * accepts. `of`: the form's values, when it has some (useHaRestart).
 * @param {{ as: any, says?: boolean, named?: Array<{ sid: string, name?: string }>|null, of?: string, onConfirm: (ack: { restart?: true }) => Promise<any> } & Record<string, any>} props
 */
function HaConfirm({ as: Confirm, says = false, named = null, of = '', onConfirm, children = null, ...rest }) {
  const restart = useHaRestart(false, of, named)
  return (
    <Confirm {...rest} showError={restart.holds} onConfirm={() => restart.guard(() => onConfirm(restart.body))}>
      {children}
      {(says || restart.shown) && <HaRestartNote may names={restart.named} />}
    </Confirm>
  )
}
export const HaConfirmDialog = (props) => <HaConfirm as={ConfirmDialog} {...props} />
/** The same in the side panel. */
export const HaConfirmForm = (props) => <HaConfirm as={ConfirmForm} {...props} />
