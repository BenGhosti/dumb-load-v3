/**
 * Regression tests for guest PIN lockout tracking.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-guest-lockout-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.GUEST_PIN_ENABLED = 'true';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const { app, initialize } = require('../src/app');
const { pinVerifyLimiter } = require('../src/middleware/rateLimiter');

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

function resetLimiter() {
  try { pinVerifyLimiter.resetKey('127.0.0.1'); } catch { /* ignore */ }
}

describe('Guest PIN lockout', () => {
  it('locks out guest-verify after repeated wrong PINs', async () => {
    // Create a guest PIN as admin
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    const adminCookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

    const created = await makeRequest('POST', '/api/guest-pins', { ttlMin: 60, maxUploads: 1 }, { Cookie: adminCookie });
    assert.strictEqual(created.status, 201, created.body);
    const guestPin = JSON.parse(created.body).pin;

    // Pick a wrong PIN with the same length that differs from master/guest
    let wrongPin = '00000';
    while (wrongPin === guestPin || wrongPin === '12345') {
      wrongPin = String(Number(wrongPin) + 1).padStart(5, '0');
    }

    // 4 failed attempts followed by a successful login must reset the counter
    for (let i = 0; i < 4; i++) {
      resetLimiter();
      const res = await makeRequest('POST', '/api/auth/guest-verify', { name: 'Tester', pin: wrongPin });
      assert.strictEqual(res.status, 401, `pre-reset attempt ${i + 1}: ${res.body}`);
    }
    resetLimiter();
    const ok = await makeRequest('POST', '/api/auth/guest-verify', { name: 'Tester', pin: guestPin });
    assert.strictEqual(ok.status, 200, ok.body);

    // 4 more failures must still be allowed (counter was reset, not at 5 yet)
    for (let i = 0; i < 4; i++) {
      resetLimiter();
      const res = await makeRequest('POST', '/api/auth/guest-verify', { name: 'Tester', pin: wrongPin });
      assert.strictEqual(res.status, 401, `post-reset attempt ${i + 1}: ${res.body}`);
    }

    // 5th failure locks the IP out; the next attempt returns 429
    resetLimiter();
    const fifth = await makeRequest('POST', '/api/auth/guest-verify', { name: 'Tester', pin: wrongPin });
    assert.strictEqual(fifth.status, 401, fifth.body);

    resetLimiter();
    const locked = await makeRequest('POST', '/api/auth/guest-verify', { name: 'Tester', pin: wrongPin });
    assert.strictEqual(locked.status, 429, `expected lockout, got ${locked.status}: ${locked.body}`);
    assert.match(JSON.parse(locked.body).error, /Too many PIN verification attempts/i);
  });
});
