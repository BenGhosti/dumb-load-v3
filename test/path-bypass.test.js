/**
 * Regression tests for path normalization auth bypasses and config-file access.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-path-bypass-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.DUMBLOAD_AUTH_MODE = 'pin';
process.env.DUMBLOAD_ADMIN_PATH = '/admin-secret';
process.env.SHOW_FILE_LIST = 'true';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const { app, initialize } = require('../src/app');

let server;
let baseUrl;
let adminCookie;

before(async () => {
  await initialize();
  // Config-like files that must never be downloadable/listed via the file API
  fs.writeFileSync(path.join(TMP_DIR, '.passkeys.json'), '[]');
  fs.writeFileSync(path.join(TMP_DIR, 'guestPins.json'), '[]');
  fs.writeFileSync(path.join(TMP_DIR, 'visible.txt'), 'hello');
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

describe('Path normalization bypasses', () => {
  it('never serves admin.html directly or via normalized/encoded paths', async () => {
    for (const route of ['/admin.html', '/./admin.html', '/admin%2ehtml', '/%2e/admin.html', '/x/../admin.html']) {
      const res = await makeRequest('GET', route);
      assert.strictEqual(res.status, 404, `${route} should be blocked, got ${res.status}`);
    }
  });

  it('applies the index.html auth redirect to normalized/encoded paths', async () => {
    for (const route of ['/index.html', '/./index.html', '/index%2ehtml']) {
      const res = await makeRequest('GET', route);
      assert.strictEqual(res.status, 302, `${route} should redirect to login, got ${res.status}`);
      assert.match(res.headers.location || '', /\/login\.html$/);
    }
  });

  it('serves normalized index.html after login', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    adminCookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

    const res = await makeRequest('GET', '/./index.html', null, { Cookie: adminCookie });
    assert.strictEqual(res.status, 200);
    assert.ok(!res.body.includes('{{AUTO_UPLOAD}}'), 'template placeholders should be replaced');
  });

  it('blocks hidden and config files via the file API', async () => {
    for (const route of ['/api/files/download/.passkeys.json', '/api/files/download/guestPins.json', '/api/files/info/.metadata']) {
      const res = await makeRequest('GET', route, null, { Cookie: adminCookie });
      assert.strictEqual(res.status, 403, `${route} should be forbidden, got ${res.status}`);
    }

    const list = await makeRequest('GET', '/api/files', null, { Cookie: adminCookie });
    assert.strictEqual(list.status, 200);
    const parsed = JSON.parse(list.body);
    const names = parsed.items.map((item) => item.name);
    assert.ok(names.includes('visible.txt'));
    assert.ok(!names.includes('guestPins.json'));
    assert.ok(!names.includes('.passkeys.json'));

    const visible = await makeRequest('GET', '/api/files/download/visible.txt', null, { Cookie: adminCookie });
    assert.strictEqual(visible.status, 200);
    assert.strictEqual(visible.body, 'hello');
  });
});
