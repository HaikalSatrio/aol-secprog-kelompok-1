import assert from 'node:assert/strict';

const base = process.argv[2] ?? 'http://127.0.0.1:8080';
const audit = '/views/admin/index.php?tab=audit';

function request(path, options = {}) {
    return fetch(new URL(path, base), { redirect: 'manual', ...options });
}

function cookies(response) {
    return response.headers.getSetCookie().map(value => value.split(';', 1)[0]).join('; ');
}

async function login(role, password) {
    const form = await request('/login.php');
    const token = (await form.text()).match(/name="csrf_token" value="([a-f0-9]+)"/);
    assert.ok(token, 'Form login harus punya token CSRF');

    const response = await request('/actions/do_login.php', {
        method: 'POST',
        headers: { cookie: cookies(form) },
        body: new URLSearchParams({ email: `${role}@shopsecure.com`, password, csrf_token: token[1] }),
    });
    assert.equal(response.status, 302, `Login ${role}`);
    assert.equal(response.headers.get('location'), '/index.php', `Login ${role} berhasil`);
    await response.text();
    return { cookie: cookies(response) };
}

const guest = await request(audit);
assert.equal(guest.headers.get('location'), '/login.php', 'Guest diarahkan ke login');
await guest.text();

for (const [role, password, expected] of [
    ['customer', 'Customer123!@#', 403],
    ['seller', 'Seller123!@#', 403],
    ['admin', 'Admin123!@#', 200],
]) {
    const headers = await login(role, password);
    const response = await request(audit, { headers });
    assert.equal(response.status, expected, `Akses audit ${role}`);
    const body = await response.text();
    const action = await request('/actions/admin/do_update_user.php', { headers });
    assert.equal(action.status, role === 'admin' ? 405 : 403, `Akses aksi admin ${role}`);
    await action.text();
    if (role === 'admin') {
        assert.match(body, /authz\.admin\.denied/);
    }
}

console.log('Akses audit guest, customer, seller, dan admin lulus.');
