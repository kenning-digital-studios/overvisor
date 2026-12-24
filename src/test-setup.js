// SPDX-License-Identifier: AGPL-3.0-or-later
// Unit tests run as the example deployment (deploy/examples/site.json) with its cluster, as the browser does once
// GET /api/v1/site has answered.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { setDefaultCluster } from './lib/cluster'
import { setSite } from './lib/site'

setSite(JSON.parse(readFileSync(resolve('deploy/examples/site.json'), 'utf8')))
setDefaultCluster('acme-lab')
