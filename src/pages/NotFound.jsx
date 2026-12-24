// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from '../lib/router'
export default function NotFound() {
  return (
    <div className="space-y-2">
      <h1 className="text-xl font-semibold">Page not found</h1>
      <p><Link className="text-cobalt underline dark:text-cobalt-soft" to="/guests">Go to guests</Link></p>
    </div>
  )
}
