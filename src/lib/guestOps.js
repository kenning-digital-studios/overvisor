// SPDX-License-Identifier: AGPL-3.0-or-later
import { ops } from '../data'

/** LXC-01: the write client for this kind of guest. The functions both kinds have go by one name. @param {'vm'|'ct'|undefined} kind */
export const guestOps = (kind) => (kind === 'ct' ? ops.ct : ops)
