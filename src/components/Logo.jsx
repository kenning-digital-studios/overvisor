// SPDX-License-Identifier: AGPL-3.0-or-later
// The logo in the header (docs/BRAND.md). The files are used as they are: never redraw, recolour or stretch them.
import emblem from '../../docs/brand/emblem.svg'
import emblemOnDark from '../../docs/brand/emblem-on-dark.svg'
import lockup from '../../docs/brand/lockup-horizontal.svg'
import lockupOnDark from '../../docs/brand/lockup-horizontal-on-dark.svg'
import { NO_SITE } from '../lib/site'

/** One picture per theme; CSS shows the right one, so the logo changes with the theme without a new render. */
function Pair({ light, dark, className = '', testid }) {
  return (
    <span aria-hidden="true" data-testid={testid} className={`shrink-0 ${className}`}>
      <img src={light} alt="" className="h-[22px] w-auto max-w-none dark:hidden" />
      <img src={dark} alt="" className="hidden h-[22px] w-auto max-w-none dark:block" />
    </span>
  )
}

/**
 * The lockup from 640 px, the emblem alone below. A site with a name of its own (site.json `name`) gets the emblem and
 * that name in Inter: the wordmark says Overvisor and nothing else. The name is always there as text for screen readers.
 * @param {{ name: string }} props
 */
export default function Logo({ name }) {
  const own = name !== NO_SITE.name
  return (
    <>
      {!own && <Pair light={lockup} dark={lockupOnDark} testid="logo-lockup" className="hidden sm:block" />}
      <Pair light={emblem} dark={emblemOnDark} testid="logo-emblem" className={own ? '' : 'sm:hidden'} />
      <span className={own ? '' : 'sr-only'}>{name}</span>
    </>
  )
}
