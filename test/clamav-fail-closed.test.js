/**
 * Regression test: ClamAV defaults to fail-closed when enabled and clamd is
 * unreachable, so uploads are not silently accepted unscanned.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';
process.env.DISABLE_SECURITY_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-clamav-failclosed-'));
process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.CLAMAV_SCAN_ENABLED = 'all';
process.env.CLAMAV_HOST = '127.0.0.1';
process.env.CLAMAV_PORT = '1';
process.env.CLAMAV_TIMEOUT_MS = '500';
delete process.env.CLAMAV_FAIL_OPEN;

const { describe, it, after } = require('node:test');
const assert = require('node:assert');

const { config } = require('../src/config');
const { runClamavScan } = require('../src/services/clamav');

after(() => {
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
});

describe('ClamAV fail-closed default', () => {
  it('defaults CLAMAV_FAIL_OPEN to false', () => {
    assert.strictEqual(config.clamavFailOpen, false);
  });

  it('rejects the scan when clamd is unreachable', async () => {
    const tmpFile = path.join(TMP_DIR, 'file.txt');
    fs.writeFileSync(tmpFile, 'content');
    const result = await runClamavScan(tmpFile);
    assert.strictEqual(result.ok, false);
    assert.strictEqual(result.status, 'clamav-error');
  });
});
