import http from 'k6/http';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';
import { check } from 'k6';
import { SharedArray } from 'k6/data';

// ---- Configuration from environment (no secrets hardcoded) ----
const BASE_URL = __ENV.BASE_URL || 'http://warden-bench:8080';
const REALM = __ENV.REALM || 'bench';
const SCENARIO = __ENV.SCENARIO || 'jwks_discovery';

const M2M_CLIENT_ID = __ENV.M2M_CLIENT_ID || '';
const M2M_CLIENT_SECRET = __ENV.M2M_CLIENT_SECRET || '';
const PKCE_CLIENT_ID = __ENV.PKCE_CLIENT_ID || '';
const PKCE_REDIRECT_URI = __ENV.PKCE_REDIRECT_URI || 'http://127.0.0.1:9999/cb';
const BENCH_USER_PASSWORD = __ENV.BENCH_USER_PASSWORD || '';
const ADMIN_SESSION_COOKIE = __ENV.ADMIN_SESSION_COOKIE || '';
const ORG_PUBLIC_IDS = (__ENV.ORG_PUBLIC_IDS || 'org_0000000000000001')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const PRE_MINTED_TOKEN_COUNT = parseInt(__ENV.PRE_MINTED_TOKEN_COUNT || '20', 10);
const USERINFO_TOKENS = (__ENV.USERINFO_TOKENS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const REALM_BASE = `${BASE_URL}/realms/${REALM}`;
const DISCOVERY_URL = `${REALM_BASE}/.well-known/openid-configuration`;
const JWKS_URL = `${REALM_BASE}/oauth2/jwks`;
const AUTHORIZE_URL = `${REALM_BASE}/oauth2/authorize`;
const TOKEN_URL = `${REALM_BASE}/oauth2/token`;
const INTROSPECT_URL = `${REALM_BASE}/oauth2/introspect`;
const USERINFO_URL = `${REALM_BASE}/userinfo`;
const LOGIN_URL = `${REALM_BASE}/login`;

// ---- SharedArrays (single memory copy across all VUs) ----
const orgSlugs = new SharedArray('org_slugs', () => {
  const arr = [];
  for (let i = 1; i <= 1000; i++) {
    arr.push(`org-${i}`);
  }
  return arr;
});

const searchPrefixes = new SharedArray('search_prefixes', () => {
  const prefixes = [];
  for (let i = 1; i <= 9; i++) {
    prefixes.push(`benchuser${i}`);
  }
  for (let i = 10; i <= 99; i++) {
    prefixes.push(`benchuser${i}`);
  }
  for (let i = 100; i <= 999; i++) {
    prefixes.push(`benchuser${i}`);
  }
  // Include email-like prefix queries to exercise the lower(email) index too.
  for (let i = 10; i <= 99; i++) {
    prefixes.push(`benchuser${i}0@`);
  }
  return prefixes;
});

const benchUsernames = new SharedArray('bench_usernames', () => {
  const users = [];
  for (let i = 1; i <= 100000; i++) {
    users.push(`benchuser${i}`);
  }
  return users;
});

// ---- Scenario definitions (run one at a time via -e SCENARIO=<name>) ----
const SCENARIO_CONFIGS = {
  jwks_discovery: {
    executor: 'ramping-arrival-rate',
    exec: 'jwksDiscovery',
    startRate: 100,
    timeUnit: '1s',
    preAllocatedVUs: 200,
    maxVUs: 1000,
    stages: [
      { duration: '15s', target: 100 },
      { duration: '25s', target: 500 },
      { duration: '25s', target: 1500 },
      { duration: '15s', target: 1500 },
    ],
  },
  m2m_org_token: {
    executor: 'ramping-arrival-rate',
    exec: 'm2mOrgToken',
    startRate: 10,
    timeUnit: '1s',
    preAllocatedVUs: 100,
    maxVUs: 600,
    stages: [
      { duration: '15s', target: 10 },
      { duration: '20s', target: 50 },
      { duration: '20s', target: 150 },
      { duration: '20s', target: 300 },
      { duration: '15s', target: 300 },
    ],
  },
  token_introspect_userinfo: {
    executor: 'constant-arrival-rate',
    exec: 'tokenIntrospectUserinfo',
    rate: 100,
    timeUnit: '1s',
    duration: '60s',
    preAllocatedVUs: 100,
    maxVUs: 400,
  },
  org_member_search: {
    executor: 'constant-arrival-rate',
    exec: 'orgMemberSearch',
    rate: 50,
    timeUnit: '1s',
    duration: '60s',
    preAllocatedVUs: 80,
    maxVUs: 300,
  },
  password_login_pkce: {
    executor: 'ramping-arrival-rate',
    exec: 'passwordLoginPkce',
    startRate: 5,
    timeUnit: '1s',
    preAllocatedVUs: 40,
    maxVUs: 200,
    stages: [
      { duration: '15s', target: 5 },
      { duration: '20s', target: 15 },
      { duration: '20s', target: 30 },
      { duration: '15s', target: 30 },
    ],
  },
};

if (!SCENARIO_CONFIGS[SCENARIO]) {
  throw new Error(`Unknown SCENARIO: ${SCENARIO}. Valid: ${Object.keys(SCENARIO_CONFIGS).join(', ')}`);
}

export const options = {
  scenarios: {
    [SCENARIO]: SCENARIO_CONFIGS[SCENARIO],
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    dropped_iterations: ['count==0'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  discardResponseBodies: SCENARIO === 'jwks_discovery' || SCENARIO === 'org_member_search',
  insecureSkipTLSVerify: true,
};

function basicAuthHeader(id, secret) {
  return `Basic ${encoding.b64encode(`${id}:${secret}`)}`;
}

function randomInt(max) {
  return Math.floor(Math.random() * max);
}

function randomUrlSafe(byteCount) {
  return encoding.b64encode(crypto.randomBytes(byteCount), 'rawurl');
}

function pkceChallenge(verifier) {
  return crypto.sha256(verifier, 'base64rawurl');
}

function parseCookies(response, existing) {
  const jar = Object.assign({}, existing || {});
  const cookies = response.cookies || {};
  for (const name of Object.keys(cookies)) {
    const entries = cookies[name];
    if (entries && entries.length > 0) {
      jar[name] = entries[entries.length - 1].value;
    }
  }
  return jar;
}

function formatCookieHeader(jar) {
  return Object.keys(jar)
    .map((k) => `${k}=${jar[k]}`)
    .join('; ');
}

function extractCsrfToken(html) {
  const m = /name="_csrf"\s+value="([^"]+)"/.exec(html) || /value="([^"]+)"\s+name="_csrf"/.exec(html);
  return m ? m[1] : null;
}

function extractQueryParam(url, name) {
  const re = new RegExp(`[?&]${name}=([^&#]+)`);
  const m = re.exec(url);
  return m ? decodeURIComponent(m[1]) : null;
}

// ---- Pre-mint token pool for token_introspect_userinfo ----
export function setup() {
  if (SCENARIO !== 'token_introspect_userinfo') {
    return {};
  }
  if (!M2M_CLIENT_ID || !M2M_CLIENT_SECRET) {
    throw new Error('M2M_CLIENT_ID and M2M_CLIENT_SECRET are required for token_introspect_userinfo');
  }
  const m2mTokens = [];
  const authHeader = basicAuthHeader(M2M_CLIENT_ID, M2M_CLIENT_SECRET);
  for (let i = 0; i < PRE_MINTED_TOKEN_COUNT; i++) {
    const org = orgSlugs[i % orgSlugs.length];
    const res = http.post(
      TOKEN_URL,
      { grant_type: 'client_credentials', organization: org },
      { headers: { Authorization: authHeader, 'Content-Type': 'application/x-www-form-urlencoded' } }
    );
    if (res.status !== 200) {
      throw new Error(`Failed to pre-mint M2M token #${i}: status=${res.status} body=${res.body}`);
    }
    const parsed = res.json();
    m2mTokens.push(parsed.access_token);
  }
  return {
    m2mTokens,
    userinfoTokens: USERINFO_TOKENS,
  };
}

// ---- 1. JWKS & Discovery ----
export function jwksDiscovery() {
  const url = (__ITER % 2 === 0) ? JWKS_URL : DISCOVERY_URL;
  const res = http.get(url, { tags: { name: (__ITER % 2 === 0) ? 'jwks' : 'openid_discovery' } });
  check(res, {
    'discovery/jwks status 200': (r) => r.status === 200,
  });
}

// ---- 2. M2M Client Credentials with Organization ----
export function m2mOrgToken() {
  const org = orgSlugs[randomInt(orgSlugs.length)];
  const res = http.post(
    TOKEN_URL,
    { grant_type: 'client_credentials', organization: org },
    {
      headers: {
        Authorization: basicAuthHeader(M2M_CLIENT_ID, M2M_CLIENT_SECRET),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      tags: { name: 'm2m_org_token' },
    }
  );
  check(res, {
    'm2m token status 200': (r) => r.status === 200,
    'm2m token has access_token': (r) => {
      try {
        return Boolean(r.json('access_token'));
      } catch (_) {
        return false;
      }
    },
  });
}

// ---- 3. Token Introspection + UserInfo ----
export function tokenIntrospectUserinfo(data) {
  const useUserinfo = data.userinfoTokens && data.userinfoTokens.length > 0 && (__ITER % 2 === 1);
  if (useUserinfo) {
    const token = data.userinfoTokens[randomInt(data.userinfoTokens.length)];
    const res = http.get(USERINFO_URL, {
      headers: { Authorization: `Bearer ${token}` },
      tags: { name: 'userinfo' },
    });
    check(res, {
      'userinfo status 200': (r) => r.status === 200,
      'userinfo has sub': (r) => {
        try {
          return Boolean(r.json('sub'));
        } catch (_) {
          return false;
        }
      },
    });
    return;
  }

  const token = data.m2mTokens[randomInt(data.m2mTokens.length)];
  const res = http.post(
    INTROSPECT_URL,
    { token },
    {
      headers: {
        Authorization: basicAuthHeader(M2M_CLIENT_ID, M2M_CLIENT_SECRET),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      tags: { name: 'introspect' },
    }
  );
  check(res, {
    'introspect status 200': (r) => r.status === 200,
    'introspect active true': (r) => {
      try {
        return r.json('active') === true;
      } catch (_) {
        return false;
      }
    },
  });
}

// ---- 4. Admin Org Member Candidate Prefix Search (V40) ----
export function orgMemberSearch() {
  const orgPublicId = ORG_PUBLIC_IDS[randomInt(ORG_PUBLIC_IDS.length)];
  const q = searchPrefixes[randomInt(searchPrefixes.length)];
  const url = `${BASE_URL}/admin/realms/${REALM}/organizations/${orgPublicId}/members/candidates?q=${encodeURIComponent(q)}`;
  const res = http.get(url, {
    headers: {
      Cookie: ADMIN_SESSION_COOKIE,
      'HX-Request': 'true',
    },
    tags: { name: 'org_member_search' },
  });
  check(res, {
    'org member search status 200': (r) => r.status === 200,
  });
}

// ---- 5. Interactive Password Login + Authorization Code + PKCE ----
export function passwordLoginPkce() {
  const username = benchUsernames[randomInt(benchUsernames.length)];
  const state = randomUrlSafe(16);
  const verifier = randomUrlSafe(32);
  const challenge = pkceChallenge(verifier);
  let cookies = {};

  const authzUrl =
    `${AUTHORIZE_URL}?response_type=code` +
    `&client_id=${encodeURIComponent(PKCE_CLIENT_ID)}` +
    `&redirect_uri=${encodeURIComponent(PKCE_REDIRECT_URI)}` +
    `&scope=${encodeURIComponent('openid profile email')}` +
    `&state=${encodeURIComponent(state)}` +
    `&code_challenge=${encodeURIComponent(challenge)}` +
    `&code_challenge_method=S256`;

  const step1 = http.get(authzUrl, { redirects: 0, tags: { name: 'pkce_authorize_init' } });
  cookies = parseCookies(step1, cookies);
  if (!check(step1, { 'pkce init 302 to login': (r) => r.status === 302 && (r.headers.Location || '').includes('/login') })) {
    return;
  }

  const loginPageUrl = step1.headers.Location.startsWith('http')
    ? step1.headers.Location
    : `${BASE_URL}${step1.headers.Location}`;
  const step2 = http.get(loginPageUrl, {
    headers: { Cookie: formatCookieHeader(cookies) },
    redirects: 0,
    tags: { name: 'pkce_login_get' },
  });
  cookies = parseCookies(step2, cookies);
  const csrf = extractCsrfToken(step2.body || '');
  if (!check(step2, { 'pkce login GET 200 with csrf': (r) => r.status === 200 && Boolean(csrf) })) {
    return;
  }

  const step3 = http.post(
    LOGIN_URL,
    { _csrf: csrf, username, password: BENCH_USER_PASSWORD },
    {
      headers: {
        Cookie: formatCookieHeader(cookies),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      redirects: 0,
      tags: { name: 'pkce_login_post' },
    }
  );
  cookies = parseCookies(step3, cookies);
  const afterLoginLoc = step3.headers.Location || '';
  if (!check(step3, { 'pkce login POST 302': (r) => r.status === 302 && afterLoginLoc.includes('/oauth2/authorize') })) {
    return;
  }

  const continueUrl = afterLoginLoc.startsWith('http') ? afterLoginLoc : `${BASE_URL}${afterLoginLoc}`;
  const step4 = http.get(continueUrl, {
    headers: { Cookie: formatCookieHeader(cookies) },
    redirects: 0,
    tags: { name: 'pkce_authorize_code' },
  });
  cookies = parseCookies(step4, cookies);
  const cbLoc = step4.headers.Location || '';
  const code = extractQueryParam(cbLoc, 'code');
  if (!check(step4, { 'pkce code redirect 302': (r) => r.status === 302 && Boolean(code) })) {
    return;
  }

  const step5 = http.post(
    TOKEN_URL,
    {
      grant_type: 'authorization_code',
      code,
      redirect_uri: PKCE_REDIRECT_URI,
      client_id: PKCE_CLIENT_ID,
      code_verifier: verifier,
    },
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      tags: { name: 'pkce_token_exchange' },
    }
  );
  check(step5, {
    'pkce token exchange 200': (r) => r.status === 200,
    'pkce token has access_token': (r) => {
      try {
        return Boolean(r.json('access_token'));
      } catch (_) {
        return false;
      }
    },
  });
}
