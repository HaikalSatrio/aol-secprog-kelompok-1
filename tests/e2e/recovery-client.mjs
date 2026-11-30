/**
 * HTTP-level (black box) tests for Section 2: account recovery, headers and
 * sensitive-file exposure. Runs against the PHP built-in server (docroot public).
 */

import fs from 'node:fs';
import path from 'node:path';

const BASE = process.argv[2] ?? 'http://127.0.0.1:8898';
const FIXTURE_FILE = process.argv[3] ?? path.join(process.cwd(), 'tests', 'tmp', 'e2e-recovery-fixtures.json');
const F = JSON.parse(fs.readFileSync(FIXTURE_FILE, 'utf8'));

let passed = 0;
const failures = [];

function check(name, condition, detail = '') {
  if (condition) {
    passed++;
    console.log(`  [PASS] ${name}`);
  } else {
    failures.push(`${name}${detail ? ' -> ' + detail : ''}`);
    console.log(`  [FAIL] ${name}${detail ? '\n         -> ' + detail : ''}`);
  }
}

function contains(body, needle, name) {
  check(name, body.includes(needle), `missing ${JSON.stringify(needle)}`);
}

function lacks(body, needle, name) {
  check(name, !body.includes(needle), `unexpected ${JSON.stringify(needle)} found`);
}

class Client {
  constructor() {
    this.cookies = new Map();
  }

  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  storeCookies(res) {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const raw of list) {
      const pair = raw.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq < 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (value === '' || /expires=Thu, 01 Jan 1970/i.test(raw)) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  async request(pathname, options = {}) {
    const headers = { ...(options.headers ?? {}) };
    if (this.cookies.size > 0) headers.cookie = this.cookieHeader();
    const res = await fetch(BASE + pathname, { ...options, headers, redirect: 'manual' });
    this.storeCookies(res);
    return res;
  }

  get(pathname) {
    return this.request(pathname);
  }

  postForm(pathname, fields) {
    return this.request(pathname, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    });
  }

  async authenticated() {
    const res = await this.get('/index.php');
    return (await res.text()).includes('Logout');
  }

  async login(email, password) {
    const page = await this.get('/login.php');
    const token = csrf(await page.text());
    const res = await this.postForm('/actions/do_login.php', {
      csrf_token: token,
      email,
      password,
    });
    return { res, authenticated: await this.authenticated() };
  }
}

function csrf(html) {
  const match = html.match(/name="csrf_token" value="([^"]+)"/);
  return match ? match[1] : null;
}

function header(res, name) {
  return res.headers.get(name) ?? '';
}

function readMailLog() {
  if (!fs.existsSync(F.mail_log)) return [];
  return fs.readFileSync(F.mail_log, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function tokenFromUrl(url) {
  try {
    return new URL(url).searchParams.get('token') ?? '';
  } catch {
    return '';
  }
}

async function requestReset(client, email) {
  const page = await client.get('/forgot-password.php');
  const html = await page.text();
  const token = csrf(html);
  const res = await client.postForm('/actions/do_forgot_password.php', {
    csrf_token: token,
    email,
  });
  return { page, html, res };
}

console.log(`\nBase URL: ${BASE}\nFixtures: ${FIXTURE_FILE}`);

// ---------------------------------------------------------------- headers --
console.log('\n== Security headers ==');

const forgotPage = await new Client().get('/forgot-password.php');
const forgotHtml = await forgotPage.text();
const csp = header(forgotPage, 'content-security-policy');
check('forgot page returns 200', forgotPage.status === 200, String(forgotPage.status));
check('CSP is present', csp.length > 0, csp);
contains(csp, "default-src 'self'", 'CSP default-src is restrictive');
contains(csp, "script-src 'self' 'nonce-", 'CSP uses a nonce for scripts');
contains(csp, "object-src 'none'", 'CSP blocks plugins');
contains(csp, "frame-ancestors 'none'", 'CSP blocks framing');
check('X-Content-Type-Options is nosniff', header(forgotPage, 'x-content-type-options') === 'nosniff');
check('X-Frame-Options is DENY', header(forgotPage, 'x-frame-options') === 'DENY');
check('Referrer-Policy is no-referrer', header(forgotPage, 'referrer-policy') === 'no-referrer');
contains(header(forgotPage, 'permissions-policy'), 'geolocation=()', 'Permissions-Policy restricts geolocation');
check('Cache-Control disables storage', header(forgotPage, 'cache-control').includes('no-store'), header(forgotPage, 'cache-control'));
check('X-Powered-By is not exposed', header(forgotPage, 'x-powered-by') === '');

// ------------------------------------------------------- sensitive files ---
console.log('\n== Sensitive file exposure ==');

const sensitiveFiles = [
  ['/.env', 'DB_PASS'],
  ['/.git/config', '[core]'],
  ['/app/config/database.php', 'PDO'],
  ['/database/schema.sql', 'CREATE TABLE'],
  ['/database/migrations/002_account_recovery.sql', 'password_resets'],
  ['/tests/e2e/recovery-client.mjs', 'import fs'],
  ['/docs/security/wp1-auth-session.md', '# WP1'],
  ['/Dockerfile', 'FROM php'],
  ['/docker-compose.yml', 'services:'],
  ['/CARA-PASANG.md', '# Cara Memasang'],
];
for (const [pathname, marker] of sensitiveFiles) {
  const res = await new Client().get(pathname);
  const body = await res.text();
  const blocked = res.status === 404 || res.status === 403 || !body.includes(marker);
  check(`${pathname} content is not exposed`, blocked, `status=${res.status}`);
}

// ------------------------------------------------------- request guards ----
console.log('\n== Forgot-password request guards ==');

const anon = new Client();
const noCsrf = await anon.postForm('/actions/do_forgot_password.php', { email: F.active_email });
check('reset request without CSRF is rejected', noCsrf.status === 403, String(noCsrf.status));

const getAction = await anon.get('/actions/do_forgot_password.php');
check('GET on forgot-password action returns 405', getAction.status === 405, String(getAction.status));

const unknownClient = new Client();
const unknown = await requestReset(unknownClient, 'nobody@example.com');
check('unknown email returns the same redirect', unknown.res.status === 303 && (unknown.res.headers.get('location') ?? '').includes('/forgot-password.php'), `${unknown.res.status} ${unknown.res.headers.get('location')}`);
const unknownHtml = await (await unknownClient.get('/forgot-password.php')).text();
contains(unknownHtml, 'Jika email tersebut terdaftar', 'unknown email shows the generic message');
lacks(unknownHtml, 'reset-password.php?token=', 'unknown email page has no reset link');

const suspended = await requestReset(new Client(), F.suspended_email);
check('suspended account returns the same redirect', suspended.res.status === 303, String(suspended.res.status));

let mail = readMailLog();
check('no mail was generated for unknown/suspended accounts', mail.every((line) => line.to !== F.suspended_email), JSON.stringify(mail.map((l) => l.to)));

// ------------------------------------------------------------ issue token --
console.log('\n== Token issuance ==');

const activeBefore = readMailLog().filter((line) => line.to === F.active_email).length;
const activeRequest = await requestReset(new Client(), F.active_email);
check('active account request returns a generic redirect', activeRequest.res.status === 303 && (activeRequest.res.headers.get('location') ?? '').includes('/forgot-password.php'), String(activeRequest.res.status));
const requestBody = await activeRequest.res.text();
lacks(requestBody, 'reset-password.php?token=', 'reset request response does not contain a reset URL');
lacks(requestBody, F.active_email, 'reset request response does not echo the email');

mail = readMailLog().filter((line) => line.to === F.active_email);
check('one reset mail was generated', mail.length === activeBefore + 1, `count=${mail.length}`);
const token = tokenFromUrl(mail.at(-1)?.url ?? '');
check('reset mail contains a 64-hex token', /^[a-f0-9]{64}$/.test(token), token);

// ------------------------------------------------------------- reset page --
console.log('\n== Reset page validation ==');

const resetClient = new Client();
const resetPage = await resetClient.get(`/reset-password.php?token=${token}`);
const resetHtml = await resetPage.text();
check('valid token renders the reset form', resetPage.status === 200 && resetHtml.includes('name="token"'), String(resetPage.status));
contains(resetHtml, `value="${token}"`, 'form carries the token');
contains(resetHtml, 'name="password"', 'form asks for a new password');
contains(resetHtml, 'name="confirm_password"', 'form asks for confirmation');

const tampered = (token[0] === 'a' ? 'b' : 'a') + token.slice(1);
const tamperedPage = await new Client().get(`/reset-password.php?token=${tampered}`);
const tamperedHtml = await tamperedPage.text();
contains(tamperedHtml, 'Tautan reset tidak valid', 'tampered token shows the invalid message');
lacks(tamperedHtml, 'name="password"', 'tampered token does not render the form');

const expiredPage = await new Client().get(`/reset-password.php?token=${F.expired_token}`);
const expiredHtml = await expiredPage.text();
contains(expiredHtml, 'Tautan reset tidak valid', 'expired token shows the invalid message');
lacks(expiredHtml, 'name="password"', 'expired token does not render the form');

const noCsrfReset = await resetClient.postForm('/actions/do_reset_password.php', {
  token,
  password: F.active_new_password,
  confirm_password: F.active_new_password,
});
check('reset submit without CSRF is rejected', noCsrfReset.status === 403, String(noCsrfReset.status));

const resetGet = await new Client().get('/actions/do_reset_password.php');
check('GET on reset action returns 405', resetGet.status === 405, String(resetGet.status));

// ------------------------------------------------------- weak password -----
console.log('\n== Password policy and single use ==');

const formToken = csrf(resetHtml);
const weak = await resetClient.postForm('/actions/do_reset_password.php', {
  csrf_token: formToken,
  token,
  password: 'short',
  confirm_password: 'short',
});
check('weak password redirects back to the form', weak.status === 303 && (weak.headers.get('location') ?? '').includes('/reset-password.php?token='), `${weak.status} ${weak.headers.get('location')}`);
const weakHtml = await (await resetClient.get(`/reset-password.php?token=${token}`)).text();
contains(weakHtml, 'Password minimal', 'weak password is rejected with a safe policy message');
contains(weakHtml, 'name="password"', 'token remains usable after a policy failure');

// ------------------------------------------------ session before reset -----
const sessionClient = new Client();
const before = await sessionClient.login(F.active_email, F.active_initial_password);
check('victim can login before the reset', before.res.status === 302 && before.authenticated);

// --------------------------------------------------------- successful ------
const freshForm = await resetClient.get(`/reset-password.php?token=${token}`);
const freshToken = csrf(await freshForm.text());
const success = await resetClient.postForm('/actions/do_reset_password.php', {
  csrf_token: freshToken,
  token,
  password: F.active_new_password,
  confirm_password: F.active_new_password,
});
check('strong password resets successfully', success.status === 303 && (success.headers.get('location') ?? '').includes('/login.php'), `${success.status} ${success.headers.get('location')}`);

check('existing session is revoked after reset', !(await sessionClient.authenticated()));
const oldLogin = await new Client().login(F.active_email, F.active_initial_password);
check('old password no longer works', oldLogin.res.status === 302 && !oldLogin.authenticated);
const newLogin = await new Client().login(F.active_email, F.active_new_password);
check('new password works', newLogin.res.status === 302 && newLogin.authenticated);

const controlClient = new Client();
const controlPage = await controlClient.get('/forgot-password.php');
const replay = await controlClient.postForm('/actions/do_forgot_password.php', {
  csrf_token: csrf(await controlPage.text()),
  email: F.other_email,
});
check('control request still works after reset', replay.status === 303);

const replayPage = await new Client().get(`/reset-password.php?token=${token}`);
const replayHtml = await replayPage.text();
contains(replayHtml, 'Tautan reset tidak valid', 'used token is rejected');
lacks(replayHtml, 'name="password"', 'used token does not render the form');

const replayClient = new Client();
const replayForm = await replayClient.get('/forgot-password.php');
const replayPost = await replayClient.postForm('/actions/do_reset_password.php', {
  csrf_token: csrf(await replayForm.text()),
  token,
  password: F.active_new_password,
  confirm_password: F.active_new_password,
});
check('replaying a used token is rejected', replayPost.status === 303 && (replayPost.headers.get('location') ?? '').includes('/forgot-password.php'), `${replayPost.status} ${replayPost.headers.get('location')}`);

// -------------------------------------------------------------- summary ----
console.log('\n' + '='.repeat(60));
const total = passed + failures.length;
if (failures.length > 0) {
  console.log(`RESULT: ${passed}/${total} passed, ${failures.length} FAILED`);
  for (const failure of failures) console.log(` - ${failure}`);
  process.exit(1);
}
console.log(`RESULT: ${passed}/${total} passed - all green`);
