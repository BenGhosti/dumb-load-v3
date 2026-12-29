/**
 * Regression tests: CORS/origin validation defaults to same-origin and
 * explicit wildcard never enables credentials.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-cors-defaults-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.BASE_URL = 'https://dumbload.example/';
delete process.env.ALLOWED_ORIGINS;
delete process.env.ALLOWED_IFRAME_ORIGINS;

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

describe('CORS defaults', () => {
  it('uses same-origin as default allowlist instead of wildcard', async () => {
    const allowed = await makeRequest('GET', '/api/auth/status', null, { Origin: 'https://dumbload.example' });
    assert.strictEqual(allowed.status, 200);
    assert.strictEqual(allowed.headers['access-control-allow-origin'], 'https://dumbload.example');
    assert.strictEqual(allowed.headers['access-control-allow-credentials'], 'true');

    const evil = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, { Origin: 'https://evil.example' });
    assert.strictEqual(evil.status, 403);
    assert.strictEqual(evil.headers['access-control-allow-origin'], undefined);
  });

  it('rejects cross-origin requests carrying a wrong Referer', async () => {
    const res = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, { Referer: 'https://evil.example/page' });
    assert.strictEqual(res.status, 403);
  });

  it('allows non-browser requests without Origin/Referer', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    const cookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');
    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'cli.txt', fileSize: 1 }, { Cookie: cookie });
    assert.strictEqual(upload.status, 200, upload.body);
  });

  it('allows same-origin requests on a host different from BASE_URL', async () => {
    const host = '192.168.50.10:3800';
    const origin = `http://${host}`;

    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' }, { Host: host });
    assert.strictEqual(login.status, 200, login.body);
    const cookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

    const script = await makeRequest('GET', '/webauthn.js', null, {
      Host: host,
      Referer: `${origin}/login.html`,
    });
    assert.strictEqual(script.status, 200);
    assert.match(script.body, /function toAuthOptions/);

    const index = await makeRequest('GET', '/', null, {
      Host: host,
      Referer: `${origin}/login.html`,
      Cookie: cookie,
    });
    assert.strictEqual(index.status, 200);

    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'alias.txt', fileSize: 1 }, {
      Host: host,
      Origin: origin,
      Cookie: cookie,
    });
    assert.strictEqual(upload.status, 200, upload.body);
  });

  it('still rejects cross-origin requests on a non-BASE_URL host', async () => {
    const res = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, {
      Host: '192.168.50.10:3800',
      Origin: 'https://evil.example',
    });
    assert.strictEqual(res.status, 403);
  });
});
