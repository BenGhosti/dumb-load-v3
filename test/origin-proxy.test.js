/**
 * Regression tests: reverse-proxy and same-origin alias handling must not
 * break login, assets, passkey RP context or reject legitimate same-origin
 * requests just because BASE_URL points to a different host.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-origin-proxy-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.DUMBLOAD_AUTH_MODE = 'both';
process.env.BASE_URL = 'http://192.168.1.50:3800/';
process.env.TRUST_PROXY = 'true';
process.env.TRUSTED_PROXY_IPS = '';
delete process.env.ALLOWED_ORIGINS;
delete process.env.ALLOWED_IFRAME_ORIGINS;
delete process.env.DUMBLOAD_RP_ID;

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

describe('Same-origin access through reverse proxy / alternate host', () => {
  const proxyHost = 'drop.example';
  const proxyOrigin = `https://${proxyHost}`;
  const proxyHeaders = {
    Host: proxyHost,
    'X-Forwarded-Proto': 'https',
  };

  it('completes PIN login and serves page, API and passkey script', async () => {
    const login = await makeRequest('POST', '/api/auth/verify-pin', { pin: '12345' }, proxyHeaders);
    assert.strictEqual(login.status, 200, login.body);
    const cookie = login.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

    const script = await makeRequest('GET', '/webauthn.js', null, {
      ...proxyHeaders,
      Referer: `${proxyOrigin}/login.html`,
    });
    assert.strictEqual(script.status, 200);
    assert.match(script.body, /function toAuthOptions/);

    const index = await makeRequest('GET', '/', null, {
      ...proxyHeaders,
      Referer: `${proxyOrigin}/login.html`,
      Cookie: cookie,
    });
    assert.strictEqual(index.status, 200);

    const upload = await makeRequest('POST', '/api/upload/init', { filename: 'proxy.txt', fileSize: 1 }, {
      ...proxyHeaders,
      Origin: proxyOrigin,
      Cookie: cookie,
    });
    assert.strictEqual(upload.status, 200, upload.body);
  });

  it('derives passkey options from the proxied public origin', async () => {
    const res = await makeRequest('POST', '/api/passkey/auth-options', {}, {
      ...proxyHeaders,
      Origin: proxyOrigin,
    });
    assert.strictEqual(res.status, 200, res.body);
    const parsed = JSON.parse(res.body);
    assert.strictEqual(parsed.options.rpId ?? parsed.options.rp?.id, proxyHost);
  });

  it('still rejects cross-origin requests through the proxy host', async () => {
    const res = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, {
      ...proxyHeaders,
      Origin: 'https://evil.example',
    });
    assert.strictEqual(res.status, 403);
  });

  it('rejects scheme mismatches on a direct host', async () => {
    const res = await makeRequest('POST', '/api/upload/init', { filename: 'x.txt', fileSize: 1 }, {
      Host: '192.168.1.50:3800',
      Referer: 'https://192.168.1.50:3800/login.html',
    });
    assert.strictEqual(res.status, 403);
  });
});
