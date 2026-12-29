/**
 * Regression tests for passkey-only mode fail-closed behavior and the
 * one-time PIN bootstrap while no passkey is registered.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-passkey-bootstrap-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.DUMBLOAD_AUTH_MODE = 'passkey';
process.env.DUMBLOAD_ADMIN_PATH = '/admin-secret';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const { app, initialize } = require('../src/app');

let server;
let baseUrl;

before(async () => {
  await initialize();
  server = http.createServer(app);
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${server.address().port}`;
      resolve();
    });
  });
});

after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
});

function makeRequest(method, route, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(baseUrl);
    const payload = body === null ? null : JSON.stringify(body);
    const req = http.request({
      host: url.hostname,
      port: url.port,
      method,
      path: route,
      headers: {
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers,
      },
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Passkey mode fail-closed', () => {
  it('requires auth for data routes when no passkey is registered', async () => {
    const files = await makeRequest('GET', '/api/files');
    assert.strictEqual(files.status, 401);

    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 });
    assert.strictEqual(upload.status, 401);

    const guestPins = await makeRequest('GET', '/api/guest-pins');
    assert.strictEqual(guestPins.status, 401);
  });

  it('rejects unauthenticated passkey registration options', async () => {
    const res = await makeRequest('POST', '/api/passkey/register-options', { name: 'evil' });
    assert.strictEqual(res.status, 401);
  });

  it('allows PIN bootstrap while no passkey exists and grants admin access', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    const setCookie = login.headers['set-cookie'];
    assert.ok(setCookie, 'bootstrap login should set a session cookie');

    const cookie = setCookie.map((c) => c.split(';')[0]).join('; ');
    const reg = await makeRequest('POST', '/api/passkey/register-options', { name: 'first-key' }, { Cookie: cookie });
    assert.strictEqual(reg.status, 200, reg.body);
    assert.ok(JSON.parse(reg.body).challengeId);

    const adminPage = await makeRequest('GET', '/admin-secret', null, { Cookie: cookie });
    assert.strictEqual(adminPage.status, 200);
  });

  it('keeps the secret admin page protected without a session', async () => {
    const adminPage = await makeRequest('GET', '/admin-secret');
    assert.strictEqual(adminPage.status, 401);
  });
});
