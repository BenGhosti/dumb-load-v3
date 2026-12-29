/**
 * Regression tests for the passkey Relying Party context.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-rp-context-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.DUMBLOAD_AUTH_MODE = 'both';
process.env.BASE_URL = 'http://dumbload.example/';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const { app, initialize } = require('../src/app');
const passkeyRoutes = require('../src/routes/passkey');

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

describe('Passkey RP context', () => {
  it('derives RP ID and origin from the request host', () => {
    const ctx = passkeyRoutes.getRpContext({
      protocol: 'https',
      headers: { host: 'drop.example:8443' },
      get: () => 'drop.example:8443',
    });
    assert.strictEqual(ctx.rpId, 'drop.example');
    assert.strictEqual(ctx.rpOrigin, 'https://drop.example:8443');
  });

  it('falls back to BASE_URL when the Host header is missing or invalid', () => {
    const ctx = passkeyRoutes.getRpContext({
      protocol: 'http',
      headers: { host: 'bad host/path' },
      get: () => 'bad host/path',
    });
    assert.strictEqual(ctx.rpId, 'dumbload.example');
    assert.strictEqual(ctx.rpOrigin, 'http://dumbload.example');
  });

  it('does not trust X-Forwarded-Proto when TRUST_PROXY is false', () => {
    const ctx = passkeyRoutes.getRpContext({
      protocol: 'http',
      headers: { 'x-forwarded-proto': 'https' },
      get: () => 'dumbload.example',
    });
    assert.strictEqual(ctx.rpOrigin, 'http://dumbload.example');
  });

  it('returns the request-derived RP ID in auth-options', async () => {
    const res = await makeRequest('POST', '/api/passkey/auth-options', {}, { Host: 'drop.example' });
    assert.strictEqual(res.status, 200, res.body);
    const parsed = JSON.parse(res.body);
    assert.strictEqual(parsed.options.rpId ?? parsed.options.rp?.id, 'drop.example');
  });
});
