/**
 * Regression test: X-Batch-Id must not skip the upload-init rate limit.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-upload-limit-'));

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

describe('Upload init rate limit', () => {
  it('cannot be bypassed with X-Batch-Id', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' });
    assert.strictEqual(login.status, 200, login.body);
    const cookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

    let rateLimited = 0;
    for (let i = 0; i < 35; i++) {
      const batchId = `${Date.now()}-${String(i).padStart(9, '0')}`;
      const res = await makeRequest(
        'POST',
        '/api/upload/init',
        { filename: `limit-${i}.txt`, fileSize: 100 },
        { Cookie: cookie, 'X-Batch-Id': batchId }
      );
      if (res.status === 429) {
        rateLimited++;
      } else {
        assert.strictEqual(res.status, 200, res.body);
      }
    }
    assert.ok(rateLimited > 0, 'expected rate limiting despite X-Batch-Id header');
  });
});
