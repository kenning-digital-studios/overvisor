// SPDX-License-Identifier: AGPL-3.0-or-later
// DEP-01 + LIVE-01: the deployment files, checked with real parsers (no images are built or run here).
import { existsSync, readFileSync } from 'node:fs'
import { parse as parseToml } from 'smol-toml'
import { describe, expect, it } from 'vitest'
import { parse as parseYaml } from 'yaml'
import { CSP } from '../../deploy/csp.js'

const read = (p) => readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8')
const compose = parseYaml(read('docker-compose.yml'))
const cfg = parseToml(read('deploy/oauth2-proxy.cfg'))
const site = read('deploy/nginx-overvisor.conf')
const container = read('deploy/nginx-container.conf')
const headers = read('deploy/nginx-security-headers.conf')
const dockerfile = read('Dockerfile')
const mainConf = read('deploy/nginx-main.conf')
const apiDockerfile = read('api/Dockerfile')
const buildEnv = read('scripts/build-env.sh')
const ignore = read('.dockerignore').split('\n')
// OIDC-01: what depends on the kind of sign-in, one env file per service and kind
const envFile = (name) => Object.fromEntries(read(`deploy/signin/${name}.env`).split('\n').filter((l) => l && !l.startsWith('#')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]))
const entraGate = envFile('entra.gate')
const oidcGate = envFile('oidc.gate')
const SIGNIN_BINDS = [
  { type: 'bind', source: '${OVERVISOR_SIGNIN_EMAILS_DIR:-/dev/null}', target: '/etc/overvisor/signin', read_only: true, bind: { create_host_path: false } },
  { type: 'bind', source: '${OVERVISOR_OIDC_CA_FILE:-/dev/null}', target: '/run/secrets/oidc-ca.pem', read_only: true, bind: { create_host_path: false } },
]

const OAUTH2_IMAGE = 'quay.io/oauth2-proxy/oauth2-proxy:v7.15.6-alpine@sha256:398b6e2ee5b8c9d61ae8f099236568b9eae9cdc28f5645542bb1e03d57d477ed'

describe('docker-compose.yml', () => {
  const app = compose.services.overvisor
  const proxy = compose.services['oauth2-proxy']

  it('has exactly the three services', () => {
    expect(Object.keys(compose.services)).toEqual(['overvisor', 'oauth2-proxy', 'overvisor-api'])
  })

  it('app: loopback port, hardening, fixed gate address, healthz check', () => {
    expect(app.build.args).toEqual({ APP_VERSION: '${APP_VERSION:-}', GIT_REF: '${GIT_REF:-}', VITE_ADAPTER: 'pve', OVERVISOR_GATE_PROXY_IP: '${OVERVISOR_GATE_PROXY_IP:-172.31.255.2}', DEPLOY_RUN_ID: '${DEPLOY_RUN_ID:-}' })
    expect(app).toMatchObject({ image: 'overvisor:latest', container_name: 'overvisor', restart: 'unless-stopped', read_only: true, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], mem_limit: '128m' })
    expect(app.ports).toEqual(['127.0.0.1:8098:8080'])
    expect(app.tmpfs.map((t) => t.split(':')[0])).toEqual(['/tmp', '/var/cache/nginx'])
    expect(app.networks.gate.ipv4_address).toBe('${OVERVISOR_GATE_APP_IP:-172.31.255.3}')
    expect(app.healthcheck.test).toEqual(['CMD', 'wget', '-q', '-O', '/dev/null', 'http://127.0.0.1:8080/healthz'])
  })

  it('oauth2-proxy: pinned image and digest, uid 65532, loopback 4183, required ids, secrets mount', () => {
    expect(proxy.image).toBe(OAUTH2_IMAGE)
    expect(proxy).toMatchObject({ container_name: 'overvisor-oauth2', user: '65532:65532', read_only: true, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], mem_limit: '128m', depends_on: ['overvisor'] })
    expect(proxy.ports).toEqual(['127.0.0.1:4183:4180'])
    expect(proxy.environment.OAUTH2_PROXY_CLIENT_ID).toMatch(/^\$\{OVERVISOR_OAUTH2_CLIENT_ID:\?/)
    expect(proxy.env_file).toEqual(['./deploy/signin/${OVERVISOR_SIGNIN:-entra}.gate.env'])
    expect(Object.keys(proxy.environment).sort()).toEqual(['OAUTH2_PROXY_CLIENT_ID', 'OAUTH2_PROXY_COOKIE_DOMAINS', 'OAUTH2_PROXY_REDIRECT_URL', 'OAUTH2_PROXY_TRUSTED_PROXY_IPS']) // nothing here may override the kind's file
    expect(entraGate.OAUTH2_PROXY_ALLOWED_GROUPS).toMatch(/^\$\{OVERVISOR_OAUTH2_ALLOWED_GROUP:\?/)
    expect(proxy.environment.OAUTH2_PROXY_TRUSTED_PROXY_IPS).toBe('${OVERVISOR_GATE_GATEWAY:-172.31.255.1}')
    expect(proxy.volumes).toEqual(['./deploy/oauth2-proxy.cfg:/etc/oauth2-proxy/oauth2-proxy.cfg:ro', '${OVERVISOR_OAUTH2_SECRETS_DIR:-/etc/overvisor/oauth2}:/run/secrets/oauth2:ro', './deploy/oauth2-templates:/etc/oauth2-proxy/templates:ro', ...SIGNIN_BINDS])
    expect(Object.keys(proxy.networks)).toEqual(['gate'])
    expect(proxy.networks.gate.ipv4_address).toBe('${OVERVISOR_GATE_PROXY_IP:-172.31.255.2}')
    expect(proxy.healthcheck.test).toEqual(['CMD', 'wget', '-q', '-O', '/dev/null', 'http://127.0.0.1:4180/ping'])
  })

  it('gate network: 172.31.255.0/29, and the fixed addresses are inside it', () => {
    expect(compose.networks.gate.ipam.config).toEqual([{ subnet: '${OVERVISOR_GATE_SUBNET:-172.31.255.0/29}', gateway: '${OVERVISOR_GATE_GATEWAY:-172.31.255.1}' }])
    const inSubnet = (ip) => ip.startsWith('172.31.255.') && Number(ip.split('.')[3]) > 0 && Number(ip.split('.')[3]) < 7
    for (const ip of ['172.31.255.1', '172.31.255.2', '172.31.255.3', '172.31.255.4']) expect(inSubnet(ip)).toBe(true)
  })

  describe('overvisor-api (LIVE-01)', () => {
    const api = compose.services['overvisor-api']
    it('uid 10098, read-only, no capabilities, 192m, tmpfs /tmp, no published port', () => {
      expect(api).toMatchObject({ image: 'overvisor-api:latest', container_name: 'overvisor-api', restart: 'unless-stopped', user: '10098:10098', read_only: true, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], mem_limit: '192m' })
      expect(api.build).toEqual({ context: './api', additional_contexts: { root: '.' }, args: { APP_VERSION: '${APP_VERSION:-}', GIT_REF: '${GIT_REF:-}', DEPLOY_RUN_ID: '${DEPLOY_RUN_ID:-}' } })
      expect(api.tmpfs).toEqual(['/tmp:size=8m,mode=1777,uid=10098,gid=10098'])
      expect(api).not.toHaveProperty('ports')
      expect(api).not.toHaveProperty('expose')
    })
    it('on the gate network only, at its fixed address', () => {
      expect(Object.keys(api.networks)).toEqual(['gate'])
      expect(api.networks.gate.ipv4_address).toBe('${OVERVISOR_GATE_API_IP:-172.31.255.4}')
    })
    it('the work order config: endpoints, token id, files in /run/secrets, the app address', () => {
      expect(api.env_file).toEqual(['./deploy/signin/${OVERVISOR_SIGNIN:-entra}.api.env'])
      expect(envFile('entra.api')).toEqual({
        OVERVISOR_TENANT_ID: '${OVERVISOR_TENANT_ID:?set OVERVISOR_TENANT_ID in .env (the Entra tenant)}',
        OVERVISOR_VIEW_GROUP: '${OVERVISOR_OAUTH2_ALLOWED_GROUP:?set OVERVISOR_OAUTH2_ALLOWED_GROUP in .env (DEP-01)}',
        OVERVISOR_ADMIN_GROUP: '${OVERVISOR_ADMIN_GROUP:?set OVERVISOR_ADMIN_GROUP in .env (ACT-01, the overvisor-admins object id)}',
        OVERVISOR_SIGNIN_DOMAINS: '${OVERVISOR_SIGNIN_DOMAINS:?set OVERVISOR_SIGNIN_DOMAINS in .env (comma separated e-mail domains)}',
      })
      expect(api.environment).toEqual({
        PVE_ENDPOINTS: '${PVE_ENDPOINTS:-}',
        PVE_TOKEN_ID: '${PVE_TOKEN_ID:-overvisor@pve!console}',
        PVE_TOKEN_FILE: '/run/secrets/pve_token',
        PVE_CA_FILE: '/run/secrets/pve-root-ca.pem',
        OVERVISOR_GATE_APP_IP: '${OVERVISOR_GATE_APP_IP:-172.31.255.3}',
        OVERVISOR_CLIENT_ID: '${OVERVISOR_OAUTH2_CLIENT_ID:?set OVERVISOR_OAUTH2_CLIENT_ID in .env (DEP-01; build-env.sh keeps it)}',
        // OIDC-01: from .env when it has the line; the API stops at one that does not fit the kind of sign-in
        OVERVISOR_SIGNIN: null,
        OVERVISOR_ENTRA_SIGNIN_CLAIM: null,
        OVERVISOR_OIDC_ISSUER: null,
        OVERVISOR_OIDC_NAME: null,
        OVERVISOR_OIDC_SCOPES: null,
        OVERVISOR_OIDC_GROUPS_CLAIM: null,
        OVERVISOR_OIDC_REFRESH: null,
        OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED: null,
        OVERVISOR_OIDC_CA_FILE: '${OVERVISOR_OIDC_CA_FILE:+/run/secrets/oidc-ca.pem}',
        OVERVISOR_STEP_UP: '${OVERVISOR_STEP_UP:-off}',
        OVERVISOR_STEP_UP_CONTEXT: '${OVERVISOR_STEP_UP_CONTEXT:-}',
        OVERVISOR_STEP_UP_SECRET_FILE: '/run/secrets/signin_client_secret',
        OVERVISOR_SIGNIN_EMAILS_FILE: '${OVERVISOR_SIGNIN_EMAILS_DIR:+/etc/overvisor/signin/emails.csv}',
        OVERVISOR_ORIGIN: 'https://${OVERVISOR_PUBLIC_HOST:?set OVERVISOR_PUBLIC_HOST in .env}',
        PVE_OPS_TOKEN_ID: '${PVE_OPS_TOKEN_ID:-overvisor-ops@pve!console}',
        PVE_OPS_TOKEN_FILE: '/run/secrets/pve_ops_token',
        OVERVISOR_AUDIT_DIR: '/var/lib/overvisor-api/audit',
        OVERVISOR_STATE_DIR: '/var/lib/overvisor-api/state',
        OVERVISOR_ALERTS_URL: null, // from .env when it has the line, else not set at all (site.json decides)
        OVERVISOR_SITE_FILE: '/etc/overvisor/site.json',
        // CLU-01: the registry (mounted; /dev/null by default, which means the one cluster above) and its site
        OVERVISOR_CLUSTERS_FILE: '/etc/overvisor/clusters.json',
        OVERVISOR_CLUSTER_ID: '${OVERVISOR_CLUSTER_ID:-}',
        OVERVISOR_CLUSTER_NAME: '${OVERVISOR_CLUSTER_NAME:-}',
        OVERVISOR_SITE: '${OVERVISOR_SITE:-}',
      })
    })
    it('token, CA and ops token are read-only binds of files, the audit and state dirs writable binds; none created on the host', () => {
      expect(api.volumes).toEqual([
        { type: 'bind', source: '${OVERVISOR_PVE_READ_TOKEN:-${OVERVISOR_PVE_SECRETS_DIR:-/etc/overvisor/pve}/token}', target: '/run/secrets/pve_token', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_PVE_CA:-${OVERVISOR_PVE_SECRETS_DIR:-/etc/overvisor/pve}/pve-root-ca.pem}', target: '/run/secrets/pve-root-ca.pem', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_PVE_OPS_TOKEN:-/etc/overvisor/pve/ops-token}', target: '/run/secrets/pve_ops_token', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_AUDIT_HOST_DIR:-/var/lib/overvisor/audit}', target: '/var/lib/overvisor-api/audit', read_only: false, bind: { create_host_path: false } },
        // CLU-01: clusters.json (default /dev/null: one cluster) and every cluster's secrets directory, read-only
        { type: 'bind', source: '${OVERVISOR_CLUSTERS_FILE:-/dev/null}', target: '/etc/overvisor/clusters.json', read_only: true, bind: { create_host_path: false } },
        // GEN-01: site.json, required (compose stops without it)
        { type: 'bind', source: "${OVERVISOR_SITE_FILE:?set OVERVISOR_SITE_FILE in .env (this deployment's site.json; start from deploy/examples/site.json)}", target: '/etc/overvisor/site.json', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_PVE_SECRETS_DIR:-/etc/overvisor/pve}', target: '/run/secrets/pve', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_PBS_SECRETS_DIR:-/dev/null}', target: '/run/secrets/pbs', read_only: true, bind: { create_host_path: false } },
        ...SIGNIN_BINDS,
        { type: 'bind', source: '${OVERVISOR_STEP_UP_SECRET_FILE:-/dev/null}', target: '/run/secrets/signin_client_secret', read_only: true, bind: { create_host_path: false } },
        { type: 'bind', source: '${OVERVISOR_STATE_HOST_DIR:-/var/lib/overvisor/state}', target: '/var/lib/overvisor-api/state', read_only: false, bind: { create_host_path: false } },
      ])
    })
    it('healthcheck on the internal /healthz (no wget or curl in python:slim)', () => {
      expect(api.healthcheck.test.slice(0, 3)).toEqual(['CMD', 'python', '-c'])
      expect(api.healthcheck.test[3]).toContain('http://127.0.0.1:8000/healthz')
    })
    it('no PVE secret in the compose file or .env.example', () => {
      for (const f of [read('docker-compose.yml'), read('.env.example')]) expect(f).not.toMatch(/PVEAPIToken|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)
    })
  })
})

describe('deploy/oauth2-proxy.cfg', () => {
  it('parses and has the Overvisor values', () => {
    expect(cfg).toMatchObject({
      http_address: '0.0.0.0:4180',
      upstreams: ['http://overvisor:8080/'],
      upstream_timeout: '60s',
      provider: 'entra-id',
      code_challenge_method: 'S256',
      client_secret_file: '/run/secrets/oauth2/client_secret',
      cookie_secret_file: '/run/secrets/oauth2/cookie_secret',
      cookie_name: '_overvisor_oauth2',
      cookie_secure: true,
      reverse_proxy: true,
      pass_user_headers: true,
      prefer_email_to_user: true,
      pass_authorization_header: true, // ACT-01: the ID token for the API
      skip_auth_routes: ['GET=^/healthz$'],
      api_routes: ['^/api/'],
    })
  })

  it('GEN-01: the tenant, the public host and the sign-in domains come from .env, each required, and are not in the file', () => {
    const env = compose.services['oauth2-proxy'].environment
    expect(entraGate.OAUTH2_PROXY_OIDC_ISSUER_URL).toMatch(/^https:\/\/login\.microsoftonline\.com\/\$\{OVERVISOR_TENANT_ID:\?[^}]+\}\/v2\.0$/)
    expect(env.OAUTH2_PROXY_REDIRECT_URL).toMatch(/^https:\/\/\$\{OVERVISOR_PUBLIC_HOST:\?[^}]+\}\/oauth2\/callback$/)
    expect(env.OAUTH2_PROXY_COOKIE_DOMAINS).toMatch(/^\$\{OVERVISOR_PUBLIC_HOST:\?/)
    expect(entraGate.OAUTH2_PROXY_EMAIL_DOMAINS).toMatch(/^\$\{OVERVISOR_SIGNIN_DOMAINS:\?/)
    for (const k of ['oidc_issuer_url', 'redirect_url', 'cookie_domains', 'email_domains']) expect(cfg).not.toHaveProperty(k)
  })

  it('OIDC-01: the Entra gate file sets nothing else', () => {
    expect(Object.keys(entraGate).sort()).toEqual(['OAUTH2_PROXY_ALLOWED_GROUPS', 'OAUTH2_PROXY_EMAIL_DOMAINS', 'OAUTH2_PROXY_OIDC_EMAIL_CLAIM', 'OAUTH2_PROXY_OIDC_ISSUER_URL'])
    expect(entraGate.OAUTH2_PROXY_OIDC_EMAIL_CLAIM).toBe('${OVERVISOR_ENTRA_SIGNIN_CLAIM:-email}') // oauth2-proxy's own default
  })

  it('OIDC-01: the oidc gate lets in only the two groups or the list of addresses', () => {
    // no group, no list: everything that lets people in is empty, and oauth2-proxy refuses to start
    expect(oidcGate.OAUTH2_PROXY_ALLOWED_GROUPS).toMatch(/^\$\{OVERVISOR_OAUTH2_ALLOWED_GROUP:\+\$\{OVERVISOR_OAUTH2_ALLOWED_GROUP\},\$\{OVERVISOR_ADMIN_GROUP:\?[^}]+\}\}$/)
    expect(oidcGate.OAUTH2_PROXY_EMAIL_DOMAINS).toBe('${OVERVISOR_OAUTH2_ALLOWED_GROUP:+*}')
    expect(oidcGate.OAUTH2_PROXY_OIDC_EMAIL_CLAIM).toBe('${OVERVISOR_OAUTH2_ALLOWED_GROUP:+sub}')
    expect(oidcGate.OAUTH2_PROXY_AUTHENTICATED_EMAILS_FILE).toBe('${OVERVISOR_SIGNIN_EMAILS_DIR:+/etc/overvisor/signin/emails.csv}')
    expect(oidcGate).toMatchObject({ OAUTH2_PROXY_PROVIDER: 'oidc', OAUTH2_PROXY_SKIP_CLAIMS_FROM_PROFILE_URL: 'true', OAUTH2_PROXY_INSECURE_OIDC_SKIP_NONCE: 'false', OAUTH2_PROXY_OIDC_ENABLED_SIGNING_ALGS: 'RS256,PS256,ES256' })
    expect(oidcGate).not.toHaveProperty('OAUTH2_PROXY_INSECURE_OIDC_ALLOW_UNVERIFIED_EMAIL')
    expect(read('deploy/signin/oidc.gate.env')).not.toMatch(/SKIP_ISSUER|INSECURE_SKIP_VERIFY/)
  })

  it('OIDC-01 review 2: oauth2-proxy may send nobody to another host, or it would put the ID token into a link that anybody can write', () => {
    expect(cfg).not.toHaveProperty('whitelist_domains')
    for (const f of ['docker-compose.yml', 'deploy/signin/entra.gate.env', 'deploy/signin/oidc.gate.env']) expect(read(f)).not.toMatch(/WHITELIST_DOMAINS/)
  })

  it('OIDC-01 review 2: the reverse proxy passes sign-out only without parameters', () => {
    expect(site).toContain('map $uri$is_args $overvisor_sign_out_args { "/oauth2/sign_out?" 1; default 0; }')
    expect(site).toContain('if ($overvisor_sign_out_args) { return 302 /oauth2/sign_out; }')
  })

  it('OIDC-01 review 8: oauth2-proxy\'s own pages get a policy from the reverse proxy, the app keeps its own', () => {
    expect(site).toMatch(/map \$upstream_http_content_security_policy \$overvisor_csp \{\s+""\s+"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";\s+default "";\s+\}/)
    for (const h of ['Content-Security-Policy $overvisor_csp', 'X-Content-Type-Options $overvisor_nosniff', 'Referrer-Policy $overvisor_referrer']) expect(site).toContain(`add_header ${h} always;`)
    // an add_header in a location would switch all of these off there
    expect(site.slice(site.indexOf('location = /ping'))).not.toContain('add_header')
  })

  it('OIDC-01: our own error and sign-in pages load nothing, and keep where the person was going', () => {
    expect(cfg.custom_templates_dir).toBe('/etc/oauth2-proxy/templates')
    for (const f of ['error', 'sign_in']) {
      const html = read(`deploy/oauth2-templates/${f}.html`)
      expect(html.startsWith(`{{define "${f}.html"}}`)).toBe(true)
      expect(html).not.toMatch(/https?:|<script|<link|src=/)
    }
    expect(read('deploy/oauth2-templates/sign_in.html')).toContain('name="rd" value="{{.Redirect}}"')
  })

  it('holds no ids or secrets (they come from .env and the secrets directory)', () => {
    for (const k of ['client_id', 'client_secret', 'cookie_secret', 'allowed_groups']) expect(cfg).not.toHaveProperty(k)
  })
})

describe('nginx', () => {
  it('host site: LE paths, http2 off, gate at 127.0.0.1:4183, 1m body, 60s timeouts', () => {
    expect(site).toContain('ssl_certificate     /etc/letsencrypt/live/overvisor.acme.example/fullchain.pem;')
    expect(site).toContain('ssl_certificate_key /etc/letsencrypt/live/overvisor.acme.example/privkey.pem;')
    expect(site).toMatch(/^\s+http2 off;\s+#/m)
    expect(site).toContain('ssl_session_cache shared:overvisor_ssl:10m;')
    expect(site).toContain('proxy_pass http://127.0.0.1:4183;')
    expect(site).toContain('client_max_body_size 1m;')
    expect(site).toContain('large_client_header_buffers 4 32k;')
    expect(site).toContain('location = /ping  { return 404; }')
    expect(site).toContain('proxy_read_timeout 60s;')
    // Upstream timeouts never smaller than nginx's.
    expect(cfg.upstream_timeout).toBe('60s')
  })

  it('container: the CSP header is the same string as the built page meta', () => {
    const m = headers.match(/add_header Content-Security-Policy "([^"]+)" always;/)
    expect(m?.[1]).toBe(CSP)
    for (const h of ['X-Content-Type-Options "nosniff"', 'Referrer-Policy "no-referrer"', 'X-Frame-Options "DENY"', 'Permissions-Policy "']) expect(headers).toContain(`add_header ${h}`)
  })

  it('container: every location includes the security headers (add_header in a location drops the server ones)', () => {
    const locations = container.split(/\n\s*location /).slice(1)
    expect(locations).toHaveLength(11)
    for (const l of locations) expect(l).toContain('include /etc/nginx/snippets/overvisor-security-headers.conf;')
    expect(container).toContain('server_tokens off;')
    expect(container).toContain('listen 8080;')
    expect(container).toContain('try_files $uri /index.html;')
    expect(container).toContain('try_files /healthz.json =404;')
    // Braces balance (a cheap syntax check without nginx -t).
    for (const f of [container, site]) expect(f.split('{').length).toBe(f.split('}').length)
  })
})

describe('/api/ in the app container (LIVE-01, ACT-01)', () => {
  const block = container.slice(container.indexOf('location /api/ {'), container.indexOf('\n    }\n', container.indexOf('location /api/ {')))
  const directives = block.split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean)

  it('only from oauth2-proxy: allow the gate proxy address, deny everything else (the loopback port included)', () => {
    expect(directives.slice(1, 3)).toEqual(['allow __OVERVISOR_GATE_PROXY_IP__;', 'deny all;'])
    expect(directives.filter((d) => d.startsWith('allow '))).toHaveLength(1)
  })
  it('ACT-01: GET, POST, PUT, DELETE; anything else 405; 64k bodies', () => {
    expect(block).toMatch(/if \(\$request_method !~ \^\(GET\|HEAD\|POST\|PUT\|DELETE\)\$\) \{\s*return 405;\s*\}/)
    expect(block).not.toContain('limit_except')
    expect(directives).toContain('client_max_body_size 64k;')
    expect(directives).toContain('proxy_pass_request_body on;')
  })
  it('to overvisor-api:8000 with exactly the headers the API needs (Authorization only here), buffering on', () => {
    expect(directives).toContain('set $overvisor_api http://overvisor-api:8000;')
    expect(directives).toContain('proxy_pass $overvisor_api;')
    expect(directives).toContain('proxy_pass_request_headers off;')
    expect(directives.filter((d) => d.startsWith('proxy_set_header ')).sort()).toEqual([
      'proxy_set_header Accept "application/json";',
      'proxy_set_header Authorization $http_authorization;',
      'proxy_set_header Connection "";',
      'proxy_set_header Content-Length $content_length;',
      'proxy_set_header Content-Type $content_type;',
      'proxy_set_header Cookie $overvisor_api_cookie;', // one of the two of a fresh sign-in, never the session's
      'proxy_set_header Host overvisor-api;',
      'proxy_set_header Origin $http_origin;',
      'proxy_set_header X-Overvisor-Intent $http_x_overvisor_intent;',
    ])
    // the ID token goes to the API and nowhere else (/api/, the sign-ins' callbacks, its sign-out, and OPS-01's console websocket and upload locations)
    expect(container.split('$http_authorization').length).toBe(6)
    expect(directives).toContain('proxy_read_timeout 45s;')
    expect(directives).toContain('proxy_buffering on;')
  })
  it('the image build fills in the proxy address and refuses to leave the placeholder', () => {
    expect(dockerfile).toContain('ARG OVERVISOR_GATE_PROXY_IP=172.31.255.2')
    expect(dockerfile).toContain('sed -i "s/__OVERVISOR_GATE_PROXY_IP__/$OVERVISOR_GATE_PROXY_IP/g" /etc/nginx/conf.d/default.conf')
    expect(dockerfile).toContain("! grep -q '__OVERVISOR_' /etc/nginx/conf.d/default.conf")
  })
  it('static locations stay as they were; the CSP stays connect-src self', () => {
    expect(CSP).toContain("connect-src 'self'")
    expect(container.match(/location [^{]+\{/g)).toEqual(['location = /healthz {', 'location /assets/ {', 'location = /index.html {', 'location /api/ {', 'location ~ ^/api/v1/(pve|fresh)-signin/callback$ {', 'location = /api/v1/sign-out {', 'location @own_sign_out {', 'location = /oauth2/sign_out {',
      'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?(vms|cts)/[A-Za-z0-9-]+/[0-9]+/console/ws$ {', 'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?nodes/[A-Za-z0-9-]+/storage/[A-Za-z0-9._-]+/upload$ {', 'location / {'])
  })
})

describe('the callbacks of the sign-in to Proxmox and of a fresh sign-in', () => {
  it('the app\'s log has its line without the query, which holds the code and the state', () => {
    expect(container).toMatch(/map \$uri \$overvisor_request \{\s*default \$request;\s*\/api\/v1\/pve-signin\/callback "\$request_method \$uri \$server_protocol";\s*\/api\/v1\/fresh-signin\/callback "\$request_method \$uri \$server_protocol";\s*\}/)
    const format = container.match(/^log_format overvisor '(.*)';$/m)[1]
    expect(format).toContain('"$overvisor_request" $status')
    expect(format).not.toMatch(/\$(request|request_uri|args|query_string|arg_\w+)\b/)
    // one log for the whole server: no location has its own, and none turns it off
    expect(container.match(/^\s*access_log .*/gm)).toEqual(['    access_log /dev/stdout overvisor;'])
    expect(container.indexOf('access_log ')).toBeLessThan(container.indexOf('location '))
  })
  it('with the API away nothing of it is in the error log either, whose lines have the whole request', () => {
    const start = 'location ~ ^/api/v1/(pve|fresh)-signin/callback$ {'
    const block = container.slice(container.indexOf(start), container.indexOf('\n    }\n', container.indexOf(start)))
    expect(block).toContain('error_log /dev/null crit;')
    expect(container.match(/^\s*error_log .*/gm)).toHaveLength(1) // every other location keeps its errors
    expect(block).toMatch(/allow __OVERVISOR_GATE_PROXY_IP__;\s*deny all;\s*if \(\$request_method != GET\) \{\s*return 405;/)
    expect(block.match(/proxy_set_header .*/g)).toEqual(['proxy_set_header Host overvisor-api;', 'proxy_set_header Accept "application/json";', 'proxy_set_header Authorization $http_authorization;', 'proxy_set_header Cookie $overvisor_api_cookie;', 'proxy_set_header Connection "";'])
  })
})

describe('OIDC-01, second review: signing out', () => {
  const blockOf = (f, start) => f.slice(f.indexOf(start), f.indexOf('\n    }\n', f.indexOf(start)))
  it('the API down: the app sends people to oauth2-proxy\'s own sign-out, with a relative address, on that path only', () => {
    const out = blockOf(container, 'location = /api/v1/sign-out {')
    expect(out).toMatch(/allow __OVERVISOR_GATE_PROXY_IP__;\s*deny all;/)
    expect(out).toContain('proxy_pass_request_headers off;')
    expect(out).toContain('proxy_intercept_errors on;')
    expect(container.match(/error_page.*/g)).toEqual(['error_page 502 503 504 = @own_sign_out;'])
    const own = blockOf(container, 'location @own_sign_out {')
    expect(own).toContain('absolute_redirect off;')
    expect(own).toContain('return 302 /oauth2/sign_out;')
  })
  it('/oauth2/sign_out: GET only in both files', () => {
    expect(blockOf(container, 'location = /oauth2/sign_out {')).toMatch(/if \(\$request_method != GET\) \{\s*return 405;/)
    expect(site).toContain('map "$request_method:$uri" $overvisor_sign_out_method { "GET:/oauth2/sign_out" 0; "~:/oauth2/sign_out$" 1; default 0; }')
    expect(site.indexOf('if ($overvisor_sign_out_method) { return 405; }')).toBeGreaterThan(0)
    expect(site.indexOf('if ($overvisor_sign_out_method)')).toBeLessThan(site.indexOf('if ($overvisor_sign_out_args)'))
  })
  it('the client cannot choose oauth2-proxy\'s redirect with a header; the app passes none of the client\'s headers on', () => {
    const passes = site.split(/\n\s*location /).filter((l) => l.includes('proxy_pass '))
    expect(passes).toHaveLength(3)
    for (const l of passes) for (const h of ['X-Auth-Request-Redirect', 'X-Forwarded-Uri']) expect(l).toContain(`proxy_set_header ${h} "";`)
    for (const l of container.split(/\n\s*location /).filter((x) => x.includes('proxy_pass '))) expect(l).toContain('proxy_pass_request_headers off;')
  })
})

describe('OPS-01: console websocket and uploads', () => {
  const blockOf = (f, start) => f.slice(f.indexOf(start), f.indexOf('\n    }\n', f.indexOf(start)))
  const dirs = (b) => b.split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean)
  const ws = dirs(blockOf(container, 'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?(vms|cts)/'))
  const up = dirs(blockOf(container, 'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?nodes/'))

  it('both: from the gate address only, to overvisor-api, the token and Origin passed, nothing else of the request', () => {
    for (const d of [ws, up]) {
      expect(d.slice(1, 3)).toEqual(['allow __OVERVISOR_GATE_PROXY_IP__;', 'deny all;'])
      expect(d).toContain('proxy_pass $overvisor_api;')
      expect(d).toContain('proxy_pass_request_headers off;')
      expect(d).toContain('proxy_set_header Authorization $http_authorization;')
      expect(d).toContain('proxy_set_header Origin $http_origin;')
      expect(d).toContain('include /etc/nginx/snippets/overvisor-security-headers.conf;')
    }
  })
  it('console: GET only, the websocket upgrade with its handshake headers, unbuffered, long reads', () => {
    expect(ws.join('\n')).toMatch(/if \(\$request_method != GET\) \{\s*return 405;\s*\}/)
    expect(ws.filter((d) => d.startsWith('proxy_set_header ')).sort()).toEqual([
      'proxy_set_header Authorization $http_authorization;', 'proxy_set_header Connection "upgrade";', 'proxy_set_header Host overvisor-api;',
      'proxy_set_header Origin $http_origin;', 'proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;',
      'proxy_set_header Sec-WebSocket-Protocol $http_sec_websocket_protocol;', 'proxy_set_header Sec-WebSocket-Version $http_sec_websocket_version;',
      'proxy_set_header Upgrade $http_upgrade;',
    ])
    expect(ws).toContain('proxy_buffering off;')
    expect(ws).toContain('proxy_read_timeout 2000s;')
  })
  it('upload: POST only, 16g, not buffered, the intent header passed, long timeouts', () => {
    expect(up.join('\n')).toMatch(/if \(\$request_method != POST\) \{\s*return 405;\s*\}/)
    expect(up).toContain('client_max_body_size 16g;')
    expect(up).toContain('proxy_request_buffering off;')
    expect(up).toContain('proxy_set_header X-Overvisor-Intent $http_x_overvisor_intent;')
    expect(up).toContain('proxy_set_header Content-Length $content_length;')
    expect(up).toContain('proxy_send_timeout 3600s;')
  })
  it('host site: the same two paths through oauth2-proxy, upgrade for the console, 16g unbuffered for uploads; 1m elsewhere', () => {
    const hws = dirs(blockOf(site, 'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?(vms|cts)/'))
    const hup = dirs(blockOf(site, 'location ~ ^/api/v1/(clusters/[a-z][a-z0-9-]+/)?nodes/'))
    expect(hws).toContain('proxy_pass http://127.0.0.1:4183;')
    expect(hws).toContain('proxy_set_header Upgrade $http_upgrade;')
    expect(hws).toContain('proxy_set_header Connection "upgrade";')
    expect(hup).toContain('client_max_body_size 16g;')
    expect(hup).toContain('proxy_request_buffering off;')
    expect(hup).toContain('proxy_pass http://127.0.0.1:4183;')
    expect(site.match(/client_max_body_size \S+;/g)).toEqual(['client_max_body_size 1m;', 'client_max_body_size 16g;'])
  })
})

describe('deploy/nginx-main.conf (non-root, read-only root)', () => {
  const directives = mainConf.split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean)

  it('pid and every temp path in /tmp; no user directive; logs to the container streams', () => {
    expect(directives).toContain('pid /tmp/nginx.pid;')
    for (const t of ['client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi']) expect(mainConf).toMatch(new RegExp(`^\\s*${t}_temp_path\\s+/tmp/${t === 'client_body' ? 'client' : t}_temp;`, 'm'))
    expect(directives.some((d) => /^user\s/.test(d))).toBe(false)
    expect(directives).toContain('error_log /dev/stderr warn;')
    expect(directives).toContain('access_log /dev/stdout;')
    expect(directives).toContain('include /etc/nginx/conf.d/*.conf;')
    expect(mainConf.split('{').length).toBe(mainConf.split('}').length)
  })

  it('the /tmp tmpfs belongs to uid 101', () => {
    expect(compose.services.overvisor.tmpfs[0]).toBe('/tmp:size=16m,mode=1777,uid=101,gid=101')
  })
})

describe('Dockerfile', () => {
  it('pins both bases by digest and runs as non-root', () => {
    const froms = dockerfile.match(/^FROM .+$/gm)
    expect(froms).toHaveLength(2)
    for (const f of froms) expect(f).toMatch(/@sha256:[0-9a-f]{64}/)
    expect(froms[0]).toMatch(/^FROM node:22-alpine@/)
    // The patched 1.30 stable (1.30.9): 1.30.7 and 1.30.8 have known CVEs fixed in 1.30.9 (DEP-01 report).
    expect(froms[1]).toMatch(/^FROM nginx:1\.30\.9-alpine@sha256:f4d899d80aace5e118306956588eb256be0a1bcac97058d98e4788cd1c9082d5$/)
    expect(dockerfile.trim().split('\n').filter((l) => l.startsWith('USER ')).pop()).toBe('USER 101:101')
    expect(dockerfile).toContain('COPY deploy/nginx-main.conf /etc/nginx/nginx.conf')
    expect(dockerfile).toContain('ENTRYPOINT ["nginx"]')
    expect(dockerfile).toContain('EXPOSE 8080')
  })

  it('both images carry the licence, the notices and the third-party licences', () => {
    expect(dockerfile).toContain('COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/overvisor/')
    expect(apiDockerfile).toContain('COPY --from=root LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/overvisor/')
    for (const f of [dockerfile, apiDockerfile]) expect(f).toContain('org.opencontainers.image.licenses="AGPL-3.0-or-later"')
  })

  it('every file it copies exists, and .dockerignore keeps secrets and bulk out', () => {
    for (const p of ['package.json', 'package-lock.json', 'deploy/nginx-main.conf', 'deploy/nginx-container.conf', 'deploy/nginx-security-headers.conf', 'scripts/check-bundle.mjs', 'LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES.md']) {
      expect(existsSync(new URL(`../../${p}`, import.meta.url))).toBe(true)
    }
    for (const p of ['node_modules', 'dist', 'test-results', 'playwright-report', '.git', 'docs/screenshots', '.env*']) expect(ignore).toContain(p)
  })
})

describe('LIVE-01 images', () => {
  it('app: built with VITE_ADAPTER=pve and the bundle check; no captures in the build context', () => {
    expect(dockerfile).toContain('ARG VITE_ADAPTER=pve')
    expect(dockerfile).toMatch(/VITE_ADAPTER="\$VITE_ADAPTER" .*npm run build/)
    expect(dockerfile).toContain('node scripts/check-bundle.mjs dist')
    for (const p of ['fixtures', 'api']) expect(ignore).toContain(p)
  })

  it('api: python:3.13-slim by digest, hashed requirements, uid 10098, uvicorn without proxy headers', () => {
    const froms = apiDockerfile.match(/^FROM .+$/gm)
    expect(froms).toEqual(['FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7'])
    expect(apiDockerfile).toContain('pip install --require-hashes --no-deps -r requirements.txt')
    expect(apiDockerfile.trim().split('\n').filter((l) => l.startsWith('USER ')).pop()).toBe('USER 10098:10098')
    expect(apiDockerfile).toContain('"--no-proxy-headers"')
    expect(apiDockerfile).toContain('EXPOSE 8000')
    const req = read('api/requirements.txt')
    const pins = req.split('\n').filter((l) => /^[a-z]/i.test(l))
    expect(pins.length).toBeGreaterThan(5)
    for (const l of pins) expect(l).toMatch(/^[A-Za-z0-9._-]+==[^ ]+ \\$/)
    expect(req.match(/--hash=sha256:[0-9a-f]{64}/g).length).toBeGreaterThanOrEqual(pins.length)
    for (const p of ['requirements.txt', 'app/main.py', 'app/pve.py', '.dockerignore']) expect(existsSync(new URL(`../../api/${p}`, import.meta.url))).toBe(true)
  })

  it('build-env.sh keeps PVE_* lines as well as OVERVISOR_* ones', () => {
    expect(buildEnv).toContain("grep -E '^(OVERVISOR|PVE)_[A-Z0-9_]+=' \"$env_file\"")
  })
})

// DEPLOY-01: both images say which deploy run built them; scripts/deploy.sh checks it (with the revision) before `up`.
describe('DEPLOY-01 image labels', () => {
  it.each([['Dockerfile', dockerfile], ['api/Dockerfile', apiDockerfile]])('%s: revision and deploy-run labels; the run id changes no layer', (_name, text) => {
    expect(text).toContain('org.opencontainers.image.revision="${GIT_REF}"')
    expect(text).toContain('LABEL org.overvisor.deploy-run="${DEPLOY_RUN_ID}"')
    // ARG DEPLOY_RUN_ID comes after the last RUN/COPY: a new run id must not invalidate a cached layer
    const lines = text.split('\n')
    const arg = lines.findIndex((l) => l.startsWith('ARG DEPLOY_RUN_ID'))
    const lastLayer = lines.map((l, i) => (/^(RUN|COPY)\b/.test(l) ? i : -1)).reduce((a, b) => Math.max(a, b), -1)
    expect(arg).toBeGreaterThan(lastLayer)
  })
})
