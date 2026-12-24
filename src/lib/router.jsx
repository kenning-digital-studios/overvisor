// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: react-router with cluster-scoped links. The pages keep writing "/guests/210", "/nodes/node2", "/ha"; these
// wrappers make them "/c/<current cluster>/guests/210" (src/lib/cluster.js cp), so no page has to know the cluster
// and a link can never point at another cluster's page by accident. Paths already under /c/ are left alone.
/* eslint-disable react-refresh/only-export-components */
import { forwardRef, useCallback } from 'react'
import {
  Link as RLink, NavLink as RNavLink, Navigate as RNavigate, useNavigate as rUseNavigate,
} from 'react-router-dom'
import { cp } from './cluster'

export { Outlet, useLocation, useOutletContext, useParams, useSearchParams } from 'react-router-dom'

/** @param {any} to */
export const scoped = (to) => (typeof to === 'string' ? cp(to) : to && typeof to.pathname === 'string' ? { ...to, pathname: cp(to.pathname) } : to)

export const Link = forwardRef(function Link({ to, ...rest }, ref) {
  return <RLink ref={ref} to={scoped(to)} {...rest} />
})

export const NavLink = forwardRef(function NavLink({ to, ...rest }, ref) {
  return <RNavLink ref={ref} to={scoped(to)} {...rest} />
})

export function Navigate({ to, ...rest }) {
  return <RNavigate to={scoped(to)} {...rest} />
}

export function useNavigate() {
  const nav = rUseNavigate()
  return useCallback((to, opts) => (typeof to === 'number' ? nav(to) : nav(scoped(to), opts)), [nav])
}
