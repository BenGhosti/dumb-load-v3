/**
 * Regression tests: guest upload log keeps ClamAV and VirusTotal scan
 * statuses separately and refunds quota without deleting the log entry.
 */

process.env.DISABLE_BATCH_CLEANUP = 'true';
process.env.DISABLE_SECURITY_CLEANUP = 'true';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dumbload-scan-status-'));
process.env.LOCAL_UPLOAD_DIR = TMP_DIR;
process.env.DUMBLOAD_CONFIG_DIR = TMP_DIR;
process.env.DUMBLOAD_PIN = '12345';
process.env.GUEST_PIN_ENABLED = 'true';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');

const {
  createGuestPin,
  recordGuestUpload,
  updateGuestUploadScanStatus,
  refundGuestUploadQuota,
  getGuestPinById,
} = require('../src/utils/guestPins');

let guest;

before(async () => {
  const created = await createGuestPin({ ttlMin: 60, maxUploads: 5, maxTotalBytes: 1024 * 1024 });
  guest = created.id;
});

after(() => {
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
});

describe('Guest upload scan status tracking', () => {
  it('keeps ClamAV and VirusTotal statuses separate', async () => {
    const entry = await recordGuestUpload(guest, 1234, {
      filename: 'clean.bin',
      scanStatus: 'clamav-ok',
    });
    assert.ok(entry);
    assert.strictEqual(entry.scanStatus, 'clamav-ok');
    assert.strictEqual(entry.vtStatus, null);

    const updated = await updateGuestUploadScanStatus(guest, entry.id, 'vt-found');
    assert.strictEqual(updated, true);

    let record = await getGuestPinById(guest);
    let logged = record.uploads.find(u => u.id === entry.id);
    assert.strictEqual(logged.scanStatus, 'clamav-ok', 'ClamAV status must not be overwritten');
    assert.strictEqual(logged.vtStatus, 'vt-found');
    assert.strictEqual(record.uploadCount, 1);
    assert.strictEqual(record.totalBytes, 1234);

    // Refund quota but keep the log entry so the verdict stays visible.
    assert.strictEqual(await refundGuestUploadQuota(guest, entry.id), true);
    assert.strictEqual(await refundGuestUploadQuota(guest, entry.id), false, 'must not refund twice');

    record = await getGuestPinById(guest);
    logged = record.uploads.find(u => u.id === entry.id);
    assert.ok(logged, 'log entry must be kept after VT verdict');
    assert.strictEqual(logged.vtStatus, 'vt-found');
    assert.strictEqual(record.uploadCount, 0);
    assert.strictEqual(record.totalBytes, 0);
  });
});
