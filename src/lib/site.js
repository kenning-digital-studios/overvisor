// SPDX-License-Identifier: AGPL-3.0-or-later
// GEN-01: this deployment's policy, from site.json through GET /api/v1/site: display name, time zone, which tag pins a
// guest or marks it critical or a template, tag colours, which addresses are never "the VM's IP", the source link.
// main.jsx loads it before the first render. Until then (and if it cannot be read) nothing is assumed: no tag has a
// meaning, and times are UTC.

/**
 * @typedef {{ pinned: string|null, critical: string|null, template: string|null, gpu: string|null, colors: Record<string, string> }} SiteTags
 * @typedef {{ name: string, timezone: string, source_url: string|null, tags: SiteTags,
 *   primary_ip: { skip_interfaces: string[], skip_ranges: string[] }, deploy: { default_template: number|null },
 *   default_cluster?: string|null }} Site
 */

/** @type {Site} */
export const NO_SITE = Object.freeze({
  name: 'Overvisor',
  timezone: 'Etc/UTC',
  source_url: null,
  tags: { pinned: null, critical: null, template: null, gpu: null, colors: {} },
  // As app/site.py: never a VM's own address, whatever the site
  primary_ip: {
    skip_interfaces: ['lo', 'loopback*', 'docker*', 'br-*', 'veth*', 'wg*', 'tailscale*', 'cni*', 'flannel*'],
    skip_ranges: ['127.0.0.0/8', '169.254.0.0/16', '172.17.0.0/16', '172.18.0.0/15', '172.20.0.0/14', '172.24.0.0/13'],
  },
  deploy: { default_template: null },
})

let site = NO_SITE

export const getSite = () => site
/** @param {any} s an answer of GET /api/v1/site, or site.json itself; what it lacks keeps NO_SITE's value */
export function setSite(s) {
  site = s && typeof s === 'object' ? {
    ...NO_SITE,
    ...s,
    tags: { ...NO_SITE.tags, ...s.tags },
    primary_ip: { ...NO_SITE.primary_ip, ...s.primary_ip },
    deploy: { ...NO_SITE.deploy, ...s.deploy },
  } : NO_SITE
}

/** Has a guest (its tags, any case) the tag this site uses for `meaning`? @param {string[]} tags @param {'pinned'|'critical'|'template'|'gpu'} meaning */
export function hasTag(tags, meaning) {
  const t = site.tags[meaning]
  return !!t && (tags ?? []).some((x) => String(x).toLowerCase() === t)
}
