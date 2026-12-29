/**
 * Regression tests: server-side PIN brute-force protection with progressive
 * lockout, Retry-After headers and rate limiting.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';
process.env.DISABLE_SECURITY_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-pin-bruteforce-'));

process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.GUEST_PIN_ENABLED = 'false';
process.env.TRUST_PROXY = 'false';

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const { app, initialize } = require('../src/app');
const { pinVerifyLimiter } = require('../src/middleware/rateLimiter');
const {
  MAX_ATTEMPTS,
  LOCKOUT_DURATION,
  MAX_LOCKOUT_DURATION,
  getLockoutDurationMs,
  getLockoutState,
  isLockedOut,
  recordAttempt,
  resetAttempts,
} = require('../src/utils/security');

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

function resetRateLimit() {
  try { pinVerifyLimiter.resetKey('127.0.0.1'); } catch { /* ignore */ }
}

describe('Progressive PIN lockout', () => {
  it('escalates lockout durations exponentially and caps at 24 hours', () => {
    const minute = 60 * 1000;
    const hour = 60 * minute;
    const durations = [0, 1, 2, 3, 4, 5, 6, 7, 8].map(getLockoutDurationMs);
    assert.deepStrictEqual(durations, [
      15 * minute,
      30 * minute,
      hour,
      2 * hour,
      4 * hour,
      8 * hour,
      16 * hour,
      24 * hour,
      24 * hour,
    ]);
  });

  it('locks out, escalates on repeated lockouts, and resets after a successful login', () => {
    const realNow = Date.now;
    let now = 1_800_000_000_000;
    const ip = '203.0.113.50';
    Date.now = () => now;

    try {
      resetAttempts(ip);

      let last;
      for (let i = 0; i < MAX_ATTEMPTS; i++) {
        last = recordAttempt(ip);
      }
      assert.strictEqual(last.count, MAX_ATTEMPTS);
      assert.strictEqual(last.lockoutDurationMs, LOCKOUT_DURATION);
      assert.strictEqual(isLockedOut(ip), true);
      assert.strictEqual(getLockoutState(ip).remainingMs, LOCKOUT_DURATION);

      // Requests during the lockout must neither extend nor escalate it.
      now += 60 * 1000;
      const during = recordAttempt(ip);
      assert.strictEqual(during.lockoutDurationMs, 14 * 60 * 1000);
      assert.strictEqual(getLockoutState(ip).remainingMs, 14 * 60 * 1000);

      // Wait out the lockout, then fail 5 more times: next lockout is 30 minutes.
      now += 14 * 60 * 1000;
      assert.strictEqual(isLockedOut(ip), false);
      for (let i = 0; i < MAX_ATTEMPTS; i++) {
        last = recordAttempt(ip);
      }
      assert.strictEqual(last.lockoutDurationMs, 2 * LOCKOUT_DURATION);
      assert.strictEqual(getLockoutState(ip).remainingMs, 2 * LOCKOUT_DURATION);

      // A successful login clears failures and escalation state.
      resetAttempts(ip);
      assert.strictEqual(isLockedOut(ip), false);
      for (let i = 0; i < MAX_ATTEMPTS; i++) {
        last = recordAttempt(ip);
      }
      assert.strictEqual(last.lockoutDurationMs, LOCKOUT_DURATION);
    } finally {
      Date.now = realNow;
      resetAttempts(ip);
    }
  });

  it('never exceeds the 24 hour maximum lockout', () => {
    assert.strictEqual(getLockoutDurationMs(100), MAX_LOCKOUT_DURATION);
  });
});

describe('PIN brute-force HTTP protection', () => {
  beforeEach(() => {
    resetRateLimit();
    resetAttempts('127.0.0.1');
  });

  it('locks out after 5 failed PIN attempts and returns Retry-After on 429', async () => {
    for (let i = 1; i <= MAX_ATTEMPTS; i++) {
      const res = await makeRequest('POST', '/api/auth/verify-pin', { pin: '00000' });
      assert.strictEqual(res.status, 401, `attempt ${i}: ${res.body}`);
      if (i < MAX_ATTEMPTS) {
        assert.match(JSON.parse(res.body).error, /attempts remaining/i);
      } else {
        assert.match(JSON.parse(res.body).error, /Account locked for 15 minutes/i);
      }
    }

    // Next request is stopped by the 15-minute rate limiter and includes Retry-After.
    const limited = await makeRequest('POST', '/api/auth/verify-pin', { pin: '00000' });
    assert.strictEqual(limited.status, 429, limited.body);
    assert.match(JSON.parse(limited.body).error, /Too many PIN verification attempts/i);
    assert.ok(Number(limited.headers['retry-after']) > 0, 'rate limiter should set Retry-After');

    // Even if the rate limiter window is reset, the progressive lockout still blocks.
    resetRateLimit();
    const locked = await makeRequest('POST', '/api/auth/verify-pin', { pin: '00000' });
    assert.strictEqual(locked.status, 429, locked.body);
    assert.match(JSON.parse(locked.body).error, /Too many PIN verification attempts/i);
    assert.match(JSON.parse(locked.body).error, /15 minutes|14 minutes/i);
    const retryAfter = Number(locked.headers['retry-after']);
    assert.ok(retryAfter > 0 && retryAfter <= 15 * 60, `unexpected Retry-After: ${locked.headers['retry-after']}`);
  });

  it('unlocks automatically after the lockout window expires', async () => {
    const realNow = Date.now;
    let offset = 0;
    const ip = '127.0.0.1';
    // Use a fixed future start time to test expiry without real waiting.
    const base = realNow() + 60 * 60 * 1000;
    Date.now = () => base + offset;

    try {
      resetAttempts(ip);
      for (let i = 0; i < MAX_ATTEMPTS; i++) {
        recordAttempt(ip);
      }
      assert.strictEqual(isLockedOut(ip), true);

      // Advance past the lockout duration and verify state unlocked.
      offset += LOCKOUT_DURATION;
      assert.strictEqual(isLockedOut(ip), false);
    } finally {
      Date.now = realNow;
      resetAttempts(ip);
    }
  });
});
