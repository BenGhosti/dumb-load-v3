/**
 * Regression tests: legacy X-Pin header / DUMBLOAD_PIN cookie must not
 * authenticate requests or bypass lockout/rate limiting.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-legacy-pin-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.DUMBLOAD_AUTH_MODE = 'pin';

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

describe('Legacy PIN auth fallback removed', () => {
  it('rejects X-Pin header on protected routes', async () => {
    const files = await makeRequest('GET', '/api/files', null, { 'X-Pin': '12345' });
    assert.strictEqual(files.status, 401);

    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, { 'X-Pin': '12345' });
    assert.strictEqual(upload.status, 401);
  });

  it('rejects DUMBLOAD_PIN cookie on protected routes', async () => {
    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, { Cookie: 'DUMBLOAD_PIN=12345' });
    assert.strictEqual(upload.status, 401);
  });

  it('still allows the normal session flow via verify-pin', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    const cookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');
    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'ok.txt', fileSize: 1 }, { Cookie: cookie });
    assert.strictEqual(upload.status, 200, upload.body);
  });
});
