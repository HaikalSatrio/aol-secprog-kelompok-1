/**
 * HTTP-level (black box) tests for section 3.
 *
 * Runs against the PHP built-in server (see run-e2e.ps1 / run-e2e.sh).
 * Uses the same credentials as the seeded database.
 */

import fs from 'node:fs';
import path from 'node:path';

const BASE = process.argv[2] ?? 'http://127.0.0.1:8899';
const FIXTURES = process.argv[3] ?? path.join(process.cwd(), 'tests', 'tmp', 'e2e-fixtures');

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

  postFile(pathname, fields, fieldName, filePath, mime, filename) {
    const fd = new FormData();
    for (const [key, value] of Object.entries(fields)) fd.append(key, value);
    const buffer = fs.readFileSync(filePath);
    fd.append(fieldName, new Blob([buffer], { type: mime }), filename);
    return this.request(pathname, { method: 'POST', body: fd });
  }
}

function csrf(html) {
  const match = html.match(/name="csrf_token" value="([^"]+)"/);
  return match ? match[1] : null;
}

const MEDIA_RE = /\/media\.php\?type=avatars(?:&amp;|&)f=([a-f0-9]{32}\.(?:webp|png|jpg))/;

async function loginAs(email, password) {
  const client = new Client();
  const page = await client.get('/login.php');
  const token = csrf(await page.text());
  const res = await client.postForm('/actions/do_login.php', { csrf_token: token, email, password });
  return { client, res };
}

console.log(`\nBase URL: ${BASE}\nFixtures: ${FIXTURES}`);

// ------------------------------------------------------------------ login --
console.log('\n== Session / profile page ==');

const { client: customer, res: loginRes } = await loginAs('customer@shopsecure.com', 'Customer123!@#');
check('customer login redirects to the catalog', loginRes.status === 302 && (loginRes.headers.get('location') ?? '').includes('/index.php'), `${loginRes.status} ${loginRes.headers.get('location')}`);

let profile = await customer.get('/profile.php');
let profileHtml = await profile.text();
check('profile page returns 200', profile.status === 200, String(profile.status));
contains(profileHtml, 'John Customer', 'profile page shows the session user');
lacks(profileHtml, 'admin@shopsecure.com', 'profile page does not leak other accounts');

// ---------------------------------------------------------------- IDOR -----
console.log('\n== Profile IDOR ==');

const idorPage = await customer.get('/profile.php?id=2&user_id=2');
const idorHtml = await idorPage.text();
contains(idorHtml, 'John Customer', '?id=2 still renders the session user');
lacks(idorHtml, 'Administrator', '?id=2 does not render the admin account');

let token = csrf(profileHtml);
let upd = await customer.postForm('/actions/do_update_profile.php', {
  csrf_token: token,
  name: 'Budi E2E',
  phone: '+62 812-0000-1111',
  bio: 'Updated by the security test.',
  id: '2',
  user_id: '2',
  role: 'admin',
  status: 'suspended',
  email: 'attacker@evil.test',
});
check('profile update redirects back (PRG)', upd.status === 302, String(upd.status));

profile = await customer.get('/profile.php?id=2');
profileHtml = await profile.text();
contains(profileHtml, 'Budi E2E', 'own profile is updated');
lacks(profileHtml, 'suspended', 'status change via profile form is ignored');
lacks(profileHtml, 'attacker@evil.test', 'email change via profile form is ignored');

// -------------------------------------------------------------- avatar -----
console.log('\n== Avatar upload ==');

token = csrf(profileHtml);
const upload = await customer.postFile('/actions/do_update_photo.php', { csrf_token: token }, 'avatar', path.join(FIXTURES, 'avatar.jpg'), 'image/jpeg', 'my-photo.jpg');
check('valid JPEG upload redirects back', upload.status === 302, String(upload.status));

profile = await customer.get('/profile.php');
profileHtml = await profile.text();
const mediaMatch = profileHtml.match(MEDIA_RE);
check('avatar is served through /media.php with a random name', mediaMatch !== null, 'no /media.php?type=avatars&f=... found');
const avatarFile = mediaMatch ? mediaMatch[1] : '';

const media = await customer.get(`/media.php?type=avatars&f=${avatarFile}`);
const mediaBytes = Buffer.from(await media.arrayBuffer());
check('media endpoint returns 200', media.status === 200, String(media.status));
check('media Content-Type is an image', (media.headers.get('content-type') ?? '').startsWith('image/webp'), media.headers.get('content-type'));
check('media sets X-Content-Type-Options: nosniff', media.headers.get('x-content-type-options') === 'nosniff', media.headers.get('x-content-type-options'));
check('media sets a restrictive CSP', (media.headers.get('content-security-policy') ?? '').includes("default-src 'none'"), media.headers.get('content-security-policy'));
check('stored avatar is really a WebP (RIFF)', mediaBytes.subarray(0, 4).toString() === 'RIFF', mediaBytes.subarray(0, 8).toString('latin1'));

console.log('\n== Direct access to the storage area ==');

const direct = await customer.get(`/storage/avatars/${avatarFile}`);
check('/storage/... is not reachable (404)', direct.status === 404, String(direct.status));

const legacy = await customer.get(`/uploads/avatars/${avatarFile}`);
check('/uploads/avatars/... is not reachable (404)', legacy.status === 404, String(legacy.status));

console.log('\n== media.php traversal attempts ==');

for (const attempt of [
  `/media.php?type=avatars&f=../../app/config/database.php`,
  `/media.php?type=avatars&f=..%2F..%2Fapp%2Fconfig%2Fdatabase.php`,
  `/media.php?type=..%2F..%2Fapp&f=${avatarFile}`,
  `/media.php?type=avatars&f=${avatarFile}%00.php`,
  `/media.php?type=avatars&f=${avatarFile}.php`,
  `/media.php?type=avatars&f[]=x`,
]) {
  const res = await customer.get(attempt);
  check(`traversal blocked: ${attempt}`, res.status === 404, String(res.status));
}

// --------------------------------------------------------- reject uploads --
console.log('\n== Malicious uploads ==');

async function uploadAndMessage(file, mime, filename, fieldName = 'avatar') {
  const page = await customer.get('/profile.php');
  const html = await page.text();
  const t = csrf(html);
  const before = (html.match(MEDIA_RE) ?? [])[1] ?? '';
  const res = await customer.postFile('/actions/do_update_photo.php', { csrf_token: t }, fieldName, file, mime, filename);
  const after = await (await customer.get('/profile.php')).text();
  return { res, before, after, current: (after.match(MEDIA_RE) ?? [])[1] ?? '' };
}

let r = await uploadAndMessage(path.join(FIXTURES, 'shell.php'), 'image/jpeg', 'shell.php');
contains(r.after, 'Format file tidak diizinkan', 'php extension is rejected with a safe message');
check('rejected upload keeps the old avatar', r.current === r.before, `${r.before} -> ${r.current}`);

r = await uploadAndMessage(path.join(FIXTURES, 'shell.jpg'), 'image/jpeg', 'shell.jpg');
contains(r.after, 'bukan gambar', 'PHP content renamed to .jpg is rejected');

r = await uploadAndMessage(path.join(FIXTURES, 'too-big.jpg'), 'image/jpeg', 'big.jpg');
contains(r.after, '2 MB', 'files bigger than 2 MB are rejected');

r = await uploadAndMessage(path.join(FIXTURES, 'wide.png'), 'image/png', 'wide.png');
contains(r.after, 'Resolusi', 'images wider than 4096 px are rejected');

r = await uploadAndMessage(path.join(FIXTURES, 'xss.svg'), 'image/svg+xml', 'xss.svg');
contains(r.after, 'Format file tidak diizinkan', 'SVG uploads are rejected');

console.log('\n== Polyglot upload is neutralised ==');

const polyBefore = (await (await customer.get('/profile.php')).text()).match(MEDIA_RE)?.[1] ?? '';
r = await uploadAndMessage(path.join(FIXTURES, 'polyglot.png'), 'image/png', 'polyglot.png');
check('polyglot PNG is accepted as an image', r.current !== '' && r.current !== polyBefore, `${polyBefore} -> ${r.current}`);
const polyBytes = Buffer.from(await (await customer.get(`/media.php?type=avatars&f=${r.current}`)).arrayBuffer());
check('PHP payload does not survive re-encoding', !polyBytes.includes(Buffer.from('<?php')), 'payload found in stored file');
check('stored polyglot is a WebP', polyBytes.subarray(0, 4).toString() === 'RIFF', polyBytes.subarray(0, 8).toString('latin1'));

// -------------------------------------------------------------- CSRF etc ---
console.log('\n== Request-level guards ==');

const beforeCsrfHtml = await (await customer.get('/profile.php')).text();
const beforeCsrfAvatar = (beforeCsrfHtml.match(MEDIA_RE) ?? [])[1] ?? '';
const noCsrf = await customer.postFile('/actions/do_update_photo.php', {}, 'avatar', path.join(FIXTURES, 'avatar.jpg'), 'image/jpeg', 'a.jpg');
check(
  'upload without CSRF token is rejected',
  noCsrf.status === 302 && (noCsrf.headers.get('location') ?? '').includes('/profile.php'),
  `${noCsrf.status} ${noCsrf.headers.get('location')}`,
);
const afterCsrfHtml = await (await customer.get('/profile.php')).text();
contains(afterCsrfHtml, 'Sesi form tidak valid', 'CSRF failure is reported to the user');
check('CSRF failure does not replace the avatar', ((afterCsrfHtml.match(MEDIA_RE) ?? [])[1] ?? '') === beforeCsrfAvatar);

const getAction = await customer.get('/actions/do_update_photo.php');
check('GET on an upload action returns 405', getAction.status === 405, String(getAction.status));

const anon = new Client();
const anonPage = await anon.get('/login.php');
const anonRes = await anon.postFile('/actions/do_update_photo.php', { csrf_token: csrf(await anonPage.text()) }, 'avatar', path.join(FIXTURES, 'avatar.jpg'), 'image/jpeg', 'a.jpg');
check('anonymous upload is redirected to login', anonRes.status === 302 && (anonRes.headers.get('location') ?? '').includes('/login.php'), `${anonRes.status} ${anonRes.headers.get('location')}`);

// --------------------------------------------------------- product image ---
console.log('\n== Product image upload ==');

const { client: seller, res: sellerLogin } = await loginAs('seller@shopsecure.com', 'Seller123!@#');
check('seller login succeeds', sellerLogin.status === 302, String(sellerLogin.status));

let editPage = await seller.get('/views/seller/edit.php?id=10');
let editHtml = await editPage.text();
check('seller can open their own product', editPage.status === 200 && editHtml.includes('Edit Product'), String(editPage.status));

const editToken = csrf(editHtml);
const productUpload = await seller.postFile('/actions/do_upload_product_image.php', { csrf_token: editToken, id: '10' }, 'image', path.join(FIXTURES, 'product.png'), 'image/png', 'product.png');
check('product image upload redirects back', productUpload.status === 302, String(productUpload.status));

editHtml = await (await seller.get('/views/seller/edit.php?id=10')).text();
const productMedia = editHtml.match(/\/media\.php\?type=products(?:&amp;|&)f=([a-f0-9]{32}\.(?:webp|png|jpg))/);
check('product image is served via /media.php?type=products', productMedia !== null);
if (productMedia) {
  const pm = await seller.get(`/media.php?type=products&f=${productMedia[1]}`);
  check('product image media returns an image', pm.status === 200 && (pm.headers.get('content-type') ?? '').startsWith('image/webp'), `${pm.status} ${pm.headers.get('content-type')}`);
}

const foreign = await seller.get('/views/seller/edit.php?id=11');
const foreignHtml = await foreign.text();
contains(foreignHtml, 'Product not found or access denied.', 'seller cannot view another seller product');

const foreignUpload = await seller.postFile('/actions/do_upload_product_image.php', { csrf_token: editToken, id: '11' }, 'image', path.join(FIXTURES, 'product.png'), 'image/png', 'x.png');
check('seller cannot upload an image for another seller product', foreignUpload.status === 404, String(foreignUpload.status));

const customerRole = await customer.postFile('/actions/do_upload_product_image.php', { csrf_token: token, id: '10' }, 'image', path.join(FIXTURES, 'product.png'), 'image/png', 'x.png');
check('customer cannot call the seller upload endpoint', customerRole.status === 403, String(customerRole.status));

// -------------------------------------------------------------- summary ----
console.log('\n' + '='.repeat(60));
const total = passed + failures.length;
if (failures.length > 0) {
  console.log(`RESULT: ${passed}/${total} passed, ${failures.length} FAILED`);
  for (const failure of failures) console.log(` - ${failure}`);
  process.exit(1);
}
console.log(`RESULT: ${passed}/${total} passed - all green`);
